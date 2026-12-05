"""Parser plugins, sequence rules and CLI smoke tests for Phase 1."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from app.cli import RotatingJsonlSink, TailFileReader, WebhookSink, _integration_sinks, _rules, format_blocklist, lint_rules, main
from app.blocklist import filter_allowed
from app.data.rules.loader import iter_rule_files, load_rule_definitions
from app.detection import PerIPDetector, compile_rule
from app.parser import (
    AccessLogParser,
    AuthLogParser,
    JSONLinesParser,
    LogEvent,
    ParserRegistry,
    SyslogParser,
)


def test_builtin_parser_edge_cases_and_auto_detection():
    access = AccessLogParser().parse('192.0.2.1 - - [01/Dec/2026:12:00:00 +0000] "GET /admin HTTP/1.1" 200 42')
    assert access and access.source_ip == "192.0.2.1" and access.path == "/admin" and access.status_code == 200
    assert AccessLogParser().parse("not an access line") is None
    auth = AuthLogParser().parse("Dec  1 12:00:00 host sshd[42]: Failed password for alice from 192.0.2.2 port 22 ssh2")
    assert auth and auth.user == "alice" and auth.source_ip == "192.0.2.2"
    assert SyslogParser().parse("Dec  1 12:00:00 host app[42]: hello") is not None
    assert JSONLinesParser({"src_ip": "client.ip", "message": "event"}).parse('{"client":{"ip":"192.0.2.3"},"event":"login failed"}').source_ip == "192.0.2.3"
    assert JSONLinesParser().parse("{bad json") is None
    assert ParserRegistry(load_plugins=False).detect(['192.0.2.1 - - [01/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1']).name == "access"


def test_sequence_engine_success_expiry_dedupe_and_key_cap():
    rule = compile_rule({"id":"s", "name":"sequence", "type":"sequence", "scope":"sequence", "severity":"High", "enabled":True, "definition":{"steps":[{"pattern":"failed","min_count":2},{"pattern":"success"}],"group_by":"src_ip","window_seconds":60}})
    detector = PerIPDetector([rule], max_ips=2)
    def event(n, raw, ip="192.0.2.1", ts="2026-12-01 12:00:00"):
        return LogEvent(n, ts, ip, raw, raw)
    assert detector.process_event(event(1, "failed")) == []
    assert detector.process_event(event(2, "failed")) == []
    alert = detector.process_event(event(3, "success"))[0]
    assert alert.trace[0]["step"] == 1 and alert.trace[-1]["line_no"] == 3
    assert detector.process_event(event(4, "success")) == []
    assert detector.process_event(event(5, "failed", "192.0.2.2", "2026-12-01 12:00:00")) == []
    assert detector.process_event(event(6, "failed", "192.0.2.2", "2026-12-01 12:00:01")) == []
    assert detector.process_event(event(7, "success", "192.0.2.2", "2026-12-01 12:02:00")) == []
    detector.process_event(event(8, "ordinary", "192.0.2.3"))
    assert len(detector._stateful) <= 2


def test_builtin_sequence_rule_files_validate():
    rules = _rules(None)
    assert {"SEQ-SSH-COMPROMISE", "SEQ-WEB-SCAN-ACCESS", "SEQ-LOGIN-PRIVESC"}.issubset({r.id for r in rules})


def test_every_builtin_rule_has_positive_and_negative_fixture():
    from pathlib import Path
    fixtures = Path(__file__).parent / "data"
    registry = ParserRegistry(load_plugins=False)
    by_id = {rule.id: rule for rule in _rules(None)}
    for rule_id, rule in by_id.items():
        sample = rule_id
        for suffix, expected in (("positive", True), ("negative", False)):
            detector = PerIPDetector([rule])
            alerts = []
            for line_no, line in enumerate((fixtures / f"{sample}.{suffix}.log").read_text().splitlines(), 1):
                event = None
                for parser_name in registry.names:
                    event = registry.get(parser_name).parse(line, line_no)
                    if event:
                        break
                if event:
                    alerts.extend(detector.process_event(event))
            assert bool(alerts) is expected, f"{rule_id} {suffix} fixture"


def test_cli_scan_json_and_rules_commands(capsys, monkeypatch):
    from io import StringIO
    monkeypatch.setattr("sys.stdin", StringIO("[12:00:00] Login failed\n"))
    code = main(["scan", "-", "--format", "legacy", "--rules", str(__import__("pathlib").Path(__file__).parents[1] / "backend" / "rules" / "default_rules.json"), "--json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["malformed_count"] == 0
    assert main(["rules", "list"]) == 0


def test_webhook_sink_posts_alert_json():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sink = WebhookSink(f"http://127.0.0.1:{server.server_port}/", rate_limit=60)
        sink.emit({"rule_id": "R1", "severity": "High", "trace": []})
        assert received == [{"rule_id": "R1", "severity": "High", "trace": []}]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_chat_sinks_use_environment_secrets_and_jsonl_writes(tmp_path, monkeypatch):
    import urllib.request

    requests = []

    class Response:
        status = 204
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return None

    def fake_urlopen(request, timeout):
        requests.append((request.full_url, json.loads(request.data), timeout))
        return Response()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr("app.cli.time.sleep", lambda _seconds: None)
    monkeypatch.setenv("TEST_SLACK_URL", "https://hooks.example/slack")
    monkeypatch.setenv("TEST_DISCORD_URL", "https://hooks.example/discord")
    monkeypatch.setenv("TEST_TELEGRAM_TOKEN", "secret-token")
    monkeypatch.setenv("TEST_TELEGRAM_CHAT", "42")
    sinks = _integration_sinks({"sinks": {
        "slack": {"webhook_env": "TEST_SLACK_URL"},
        "discord": {"webhook_env": "TEST_DISCORD_URL"},
        "telegram": {"token_env": "TEST_TELEGRAM_TOKEN", "chat_id_env": "TEST_TELEGRAM_CHAT"},
    }})
    alert = {"rule_id": "R1", "rule_name": "test", "severity": "High", "source_ip": "192.0.2.1"}
    for sink in sinks[1:]:
        sink.emit(alert)
    assert requests[0][1]["text"].startswith("[High] R1")
    assert "content" in requests[1][1]
    assert requests[2][1]["chat_id"] == "42"
    assert "secret-token" not in str(requests[2][1])
    output = tmp_path / "alerts.jsonl"
    file_sink = RotatingJsonlSink(str(output), max_bytes=1024, backups=1)
    file_sink.emit(alert)
    assert json.loads(output.read_text(encoding="utf-8")) == alert


def test_packaged_rule_data_and_rule_linter():
    definitions = load_rule_definitions()
    assert len(definitions) >= 25
    assert len(iter_rule_files()) >= 6
    assert lint_rules() == []
    assert all(item.get("tags") and item.get("references") and item.get("false_positive_note") for item in definitions)


def test_blocklist_validation_formats_and_allowlist_filters():
    records = [{"ip": "192.0.2.8"}, {"ip": "192.0.2.8"}, {"ip": "192.0.2.99"}, {"ip": "invalid"}]
    ips = filter_allowed(records, {"ips": [], "cidrs": ["192.0.2.0/24"]})
    assert ips == []
    ips = filter_allowed(records, {"ips": [], "cidrs": []})
    assert ips == ["192.0.2.8", "192.0.2.99"]
    assert format_blocklist(ips, "nginx").splitlines()[0] == "deny 192.0.2.8;"
    assert "iptables -A INPUT" in format_blocklist(ips, "iptables")
    assert "add element inet filter blocklist" in format_blocklist(ips, "nftables")
    assert "(?P<host>" in format_blocklist(ips, "fail2ban")


def test_allowlist_suppresses_match_and_counts_it():
    rule = compile_rule({"id":"line", "name":"line", "type":"regex", "scope":"line", "severity":"High", "enabled":True, "definition":{"pattern":"bad"}})
    detector = PerIPDetector([rule], allowlist={"ips": ["192.0.2.55"], "cidrs": [], "users": [], "paths": []})
    assert detector.process_event(LogEvent(1, "12:00:00", "192.0.2.55", "bad request", "bad request")) == []
    assert detector.suppressed_count == 1


def test_synthetic_rule_generator_is_seed_deterministic():
    from app.scripts.evaluate_synthetic import generate

    assert generate(seed=23, count=100) == generate(seed=23, count=100)
    assert generate(seed=23, count=100) != generate(seed=24, count=100)


def test_tail_reader_append_truncate_and_rotation(tmp_path):
    path = tmp_path / "service.log"
    path.write_text("old initial line\n")
    follower = TailFileReader(path)
    try:
        assert follower.read_available() == []
        with path.open("a") as stream:
            stream.write("appended event\n")
        assert follower.read_available() == ["appended event\n"]
        path.write_text("x\n")
        assert follower.read_available() == ["x\n"]
        rotated = tmp_path / "service.log.1"
        path.rename(rotated)
        path.write_text("after rotation\n")
        assert follower.read_available() == ["after rotation\n"]
    finally:
        follower.close()
