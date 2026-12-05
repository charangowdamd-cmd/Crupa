"""CLPD command line scanner, live tailer, rule tools and API server."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import asdict, replace
from itertools import chain, islice
from pathlib import Path
from logging.handlers import RotatingFileHandler
from collections import OrderedDict
from urllib.parse import quote

from app.db import Database, Repository
from app.data.rules.loader import load_rule_definitions
from app.config import load_config
from app.enrichment import get_geoip_enricher
from app.detection import PerIPDetector, compile_rule, load_rules_from_file
from app.parser import MalformedLine, ParserRegistry, Tokenizer


class AlertSink:
    """Minimal alert output interface."""
    def emit(self, alert: dict) -> None:
        raise NotImplementedError


class AlertDispatcher:
    """Deduplicate repeated alert records and rate-limit by rule for all sinks."""

    def __init__(self, sinks: list[AlertSink], per_rule_per_minute: int = 60, dedupe_capacity: int = 20_000) -> None:
        self.sinks = sinks
        self.interval = 60 / max(1, per_rule_per_minute)
        self.capacity = dedupe_capacity
        self.last_rule_emit: dict[str, float] = {}
        self.seen: OrderedDict[tuple, float] = OrderedDict()

    def emit(self, alert: dict) -> bool:
        """Send a new alert to each sink, returning false when gated."""
        now = time.monotonic()
        key = (alert.get("rule_id"), alert.get("source_ip"), tuple(alert.get("line_numbers", [])))
        if key in self.seen:
            return False
        if now - self.last_rule_emit.get(str(alert.get("rule_id")), 0) < self.interval:
            return False
        self.seen[key] = now
        self.seen.move_to_end(key)
        while len(self.seen) > self.capacity:
            self.seen.popitem(last=False)
        self.last_rule_emit[str(alert.get("rule_id"))] = now
        for sink in self.sinks:
            sink.emit(alert)
        return True


class ConsoleSink(AlertSink):
    """Print compact human readable alerts."""
    def __init__(self) -> None:
        self._header_printed = False

    def emit(self, alert: dict) -> None:
        if not self._header_printed:
            print(f"{'SEVERITY':<10} {'RULE':<24} {'SOURCE':<18} {'LINES':<12} NAME")
            self._header_printed = True
        print(f"{alert['severity']:<10} {alert['rule_id']:<24} {alert['source_ip']:<18} {','.join(map(str, alert['line_numbers'])):<12} {alert['rule_name']}")
        for item in alert.get("trace", []):
            print(f"           ↳ {item}")


class TailFileReader:
    """Incrementally read appended lines and reopen on rotation or truncation."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.stream = None
        self.identity = None

    def read_available(self) -> list[str]:
        """Return lines currently available, without blocking for future writes."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return []
        identity = (stat.st_dev, stat.st_ino)
        rotated = self.stream is not None and identity != self.identity
        truncated = self.stream is not None and stat.st_size < self.stream.tell()
        if self.stream is None or rotated or truncated:
            if self.stream:
                self.stream.close()
            self.stream = _open_tail_stream(self.path)
            if not rotated and not truncated:
                self.stream.seek(0, os.SEEK_END)
            self.identity = identity
        lines = []
        while line := self.stream.readline():
            lines.append(line)
        return lines

    def close(self) -> None:
        """Close the active file handle."""
        if self.stream:
            self.stream.close()
            self.stream = None


def _open_tail_stream(path: Path):
    """Open logs with delete sharing on Windows so logrotate can rename them."""
    if os.name != "nt":
        return path.open("r", encoding="utf-8", errors="replace")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    create_file = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create_file.restype = ctypes.c_void_p
    handle = create_file(str(path), 0x80000000, 0x1 | 0x2 | 0x4, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), f"Could not open log file: {path}")
    descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    return os.fdopen(descriptor, "r", encoding="utf-8", errors="replace")


class WebhookSink(AlertSink):
    """POST JSON alerts with bounded retries and per-rule rate limiting."""
    def __init__(self, url: str, timeout: float = 5, retries: int = 3, rate_limit: int = 60, transform=None) -> None:
        if timeout <= 0 or retries < 0 or rate_limit < 1:
            raise ValueError("timeout and rate_limit must be positive; retries must be >= 0")
        self.url, self.timeout, self.retries, self.rate_limit = url, timeout, retries, rate_limit
        self._last_sent: dict[str, float] = {}
        self.transform = transform or (lambda alert: alert)

    def emit(self, alert: dict) -> None:
        now = time.monotonic()
        if now - self._last_sent.get(alert["rule_id"], 0) < 60 / self.rate_limit:
            return
        body = json.dumps(self.transform(alert)).encode()
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as response:
                    if response.status < 300:
                        self._last_sent[alert["rule_id"]] = time.monotonic()
                        return
            except (OSError, urllib.error.URLError):
                if attempt >= self.retries:
                    raise
            time.sleep(min(0.25 * (2**attempt), 4))


class RotatingJsonlSink(AlertSink):
    """Write JSON alerts to a size-rotated JSON Lines file."""

    def __init__(self, path: str, max_bytes: int = 5_000_000, backups: int = 3) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.logger = logging.getLogger(f"crupa.alerts.{Path(path).resolve()}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        if not self.logger.handlers:
            handler = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(handler)

    def emit(self, alert: dict) -> None:
        """Append one JSON object to the configured rotating file."""
        self.logger.info(json.dumps(alert, ensure_ascii=False))


def _integration_sinks(config: dict, webhook: str | None = None, jsonl_file: str | None = None) -> list[AlertSink]:
    """Build output sinks from safe endpoint settings and secret environment variables."""
    sinks: list[AlertSink] = [ConsoleSink()]
    if webhook:
        sinks.append(WebhookSink(webhook))
    if jsonl_file:
        sinks.append(RotatingJsonlSink(jsonl_file))
    options = config.get("sinks", {})
    configured_jsonl = options.get("jsonl", {}).get("path")
    if configured_jsonl and configured_jsonl != jsonl_file:
        sinks.append(RotatingJsonlSink(configured_jsonl))
    slack_env = options.get("slack", {}).get("webhook_env", "CRUPA_SLACK_WEBHOOK")
    slack_url = os.getenv(slack_env)
    if slack_url:
        sinks.append(WebhookSink(slack_url, transform=lambda alert: {"text": f"[{alert['severity']}] {alert['rule_id']} {alert['rule_name']} from {alert['source_ip']}"}))
    discord_env = options.get("discord", {}).get("webhook_env", "CRUPA_DISCORD_WEBHOOK")
    discord_url = os.getenv(discord_env)
    if discord_url:
        sinks.append(WebhookSink(discord_url, transform=lambda alert: {"content": f"[{alert['severity']}] {alert['rule_id']} {alert['rule_name']} from {alert['source_ip']}"}))
    telegram = options.get("telegram", {})
    token = os.getenv(telegram.get("token_env", "CRUPA_TELEGRAM_BOT_TOKEN"))
    chat_id = os.getenv(telegram.get("chat_id_env", "CRUPA_TELEGRAM_CHAT_ID"))
    if token and chat_id:
        url = f"https://api.telegram.org/bot{quote(token, safe='')}/sendMessage"
        sinks.append(WebhookSink(url, transform=lambda alert: {"chat_id": chat_id, "text": f"[{alert['severity']}] {alert['rule_id']} {alert['rule_name']} from {alert['source_ip']}"}))
    return sinks


def _rules(path: str | None) -> list:
    if path:
        p = Path(path)
        files = [p] if p.is_file() else sorted(p.rglob("*.json"))
        result = []
        for file in files:
            loaded = load_rules_from_file(file)
            result.extend(loaded)
        return result
    return [compile_rule(rule) for rule in load_rule_definitions()]


def lint_rules(samples_dir: str | Path = "tests/data", rules_path: str | None = None) -> list[str]:
    """Check rule metadata, duplicate identifiers, and paired sample fixtures."""
    if rules_path:
        files = [Path(rules_path)] if Path(rules_path).is_file() else sorted(Path(rules_path).rglob("*.json"))
        definitions = []
        for file in files:
            loaded = json.loads(file.read_text(encoding="utf-8"))
            definitions.extend(loaded if isinstance(loaded, list) else [loaded])
    else:
        definitions = load_rule_definitions()
    issues = []
    seen: set[str] = set()
    sample_root = Path(samples_dir)
    for definition in definitions:
        rule_id = str(definition.get("id", "<missing-id>"))
        if rule_id in seen:
            issues.append(f"duplicate rule id: {rule_id}")
        seen.add(rule_id)
        for field in ("name", "description", "severity", "tags", "references", "false_positive_note"):
            if not definition.get(field):
                issues.append(f"{rule_id}: missing metadata field '{field}'")
        for label in ("positive", "negative"):
            if not (sample_root / f"{rule_id}.{label}.log").is_file():
                issues.append(f"{rule_id}: missing {label} sample at {sample_root}")
    return issues


def format_blocklist(ips: list[str], output_format: str) -> str:
    """Render validated addresses as plain, nginx, firewall, or fail2ban text."""
    if output_format == "plain":
        return "\n".join(ips)
    if output_format == "nginx":
        return "\n".join(f"deny {address};" for address in ips)
    if output_format == "iptables":
        return "\n".join(f"iptables -A INPUT -s {address} -j DROP" for address in ips)
    if output_format == "nftables":
        return "\n".join(f"add element inet filter blocklist {{ {address} }}" for address in ips)
    if output_format == "fail2ban":
        expressions = [address.replace(".", r"\.") for address in ips if ":" not in address]
        expressions += [address for address in ips if ":" in address]
        return "[Definition]\nfailregex = ^.*(?P<host>(?:" + "|".join(expressions) + ")).*$\nignoreregex =\n"
    raise ValueError(f"Unsupported blocklist format {output_format!r}")


def _event_line(parser, raw: str, line_no: int):
    event = parser.parse(raw, line_no)
    return event


def _scan_lines(lines: Iterable[str], format_name: str, rules: list, max_keys: int = 100_000, allowlist: dict | None = None):
    registry = ParserRegistry()
    if format_name == "auto":
        iterator = iter(lines)
        sample = list(islice(iterator, 20))
        preferred = registry.detect(sample)
        parsers = [preferred, *(registry.get(name) for name in registry.names if name not in {"legacy", preferred.name}), registry.get("legacy")]
        lines = chain(sample, iterator)
    else:
        preferred = registry.get(format_name)
        parsers = [preferred]
    detector = PerIPDetector(rules, max_ips=max_keys, allowlist=allowlist)
    alerts, malformed, events = [], [], []
    formats_seen = set()
    for line_no, raw in enumerate(lines, 1):
        parser, event = None, None
        for candidate in parsers:
            event = candidate.parse(raw, line_no)
            if event is not None:
                parser = candidate
                break
        if event is None:
            malformed.append(MalformedLine(line_no, raw.rstrip("\r\n"), "unrecognized_format"))
            continue
        events.append(event)
        assert parser is not None
        formats_seen.add(parser.name)
        alerts.extend(detector.process_event(event))
    return (next(iter(formats_seen)) if len(formats_seen) == 1 else "mixed" if formats_seen else preferred.name), events, malformed, alerts, detector.suppressed_count


def _alert_dict(alert, geoip_database: str | None = None) -> dict:
    """Serialize an alert and enrich its IP when an optional local database exists."""
    result = asdict(alert)
    if geoip_database:
        result["geoip"] = get_geoip_enricher(geoip_database).lookup(alert.source_ip)
    return result


def _stored_events(events: list) -> list[tuple[int, str, str, str, str]]:
    """Convert normalized events to the existing SQLite event record shape."""
    tokenizer = Tokenizer()
    return [
        (event.line_no, event.timestamp, event.source_ip, event.raw, tokenizer.tokenize(event))
        for event in events
    ]


def _tail_file(path: Path, format_name: str, rules: list, sinks: list[AlertSink], store: bool, max_keys: int, allowlist: dict | None = None, geoip_database: str | None = None) -> int:
    detector = PerIPDetector(rules, max_ips=max_keys, allowlist=allowlist)
    dispatcher = AlertDispatcher(sinks)
    registry = ParserRegistry()
    preferred = registry.get(format_name) if format_name != "auto" else None
    parsers = [preferred] if preferred else [registry.get(name) for name in registry.names]
    db = Database() if store else None
    repo = Repository(db) if db else None
    line_no = 0
    malformed = 0
    stored_events = []
    stored_alerts = []
    started = time.perf_counter()
    chunk_malformed = 0
    persisted_suppressed = 0
    follower = TailFileReader(path)
    try:
        while True:
            new_lines = follower.read_available()
            if not new_lines:
                time.sleep(.2)
                continue
            for raw in new_lines:
                line_no += 1
                if preferred is None and line_no == 1:
                    detected = registry.detect([raw])
                    parsers = [detected, *(candidate for candidate in parsers if candidate.name != detected.name)]
                event = None
                for candidate in parsers:
                    event = candidate.parse(raw, line_no)
                    if event is not None:
                        break
                if event is None:
                    malformed += 1
                    chunk_malformed += 1
                else:
                    stored_events.append(event)
                    for alert in detector.process_event(event):
                        if geoip_database:
                            alert = replace(alert, geoip=get_geoip_enricher(geoip_database).lookup(alert.source_ip))
                        stored_alerts.append(alert)
                        payload = _alert_dict(alert)
                        dispatcher.emit(payload)
                if db and line_no % 1_000 == 0:
                    assert repo is not None
                    newly_suppressed = detector.suppressed_count - persisted_suppressed
                    repo.save_scan(path.name, 1_000, chunk_malformed, 0, _stored_events(stored_events), stored_alerts, newly_suppressed)
                    persisted_suppressed = detector.suppressed_count
                    stored_events.clear()
                    stored_alerts.clear()
                    chunk_malformed = 0
    except KeyboardInterrupt:
        print(f"Stopped tail; suppressed {detector.suppressed_count} alert(s); skipped {malformed} malformed line(s).", file=sys.stderr)
    finally:
        follower.close()
        if db:
            assert repo is not None
            if stored_events or stored_alerts or line_no % 1_000:
                repo.save_scan(path.name, line_no % 1_000, chunk_malformed, (time.perf_counter() - started) * 1000, _stored_events(stored_events), stored_alerts, detector.suppressed_count - persisted_suppressed)
            db.close()
    return 0


def _tail_stdin(format_name: str, rules: list, sinks: list[AlertSink], store: bool, max_keys: int, allowlist: dict | None = None, geoip_database: str | None = None) -> int:
    """Consume stdin line-by-line and emit findings immediately."""
    registry = ParserRegistry()
    parsers = [registry.get(format_name)] if format_name != "auto" else [registry.get(name) for name in registry.names]
    detector = PerIPDetector(rules, max_ips=max_keys, allowlist=allowlist)
    dispatcher = AlertDispatcher(sinks)
    db = Database() if store else None
    repo = Repository(db) if db else None
    events, alerts = [], []
    malformed = 0
    chunk_malformed = 0
    line_no = 0
    persisted_suppressed = 0

    def flush(chunk_size: int) -> None:
        nonlocal chunk_malformed, persisted_suppressed
        if repo is not None:
            newly_suppressed = detector.suppressed_count - persisted_suppressed
            repo.save_scan("stdin", chunk_size, chunk_malformed, 0, _stored_events(events), alerts, newly_suppressed)
            persisted_suppressed = detector.suppressed_count
        events.clear()
        alerts.clear()
        chunk_malformed = 0

    try:
        for line_no, raw in enumerate(sys.stdin, 1):
            if format_name == "auto" and line_no == 1:
                detected = registry.detect([raw])
                parsers = [detected, *(candidate for candidate in parsers if candidate.name != detected.name)]
            event = next((parsed for candidate in parsers if (parsed := candidate.parse(raw, line_no)) is not None), None)
            if event is None:
                malformed += 1
                chunk_malformed += 1
                if db and line_no % 1_000 == 0:
                    flush(1_000)
                continue
            events.append(event)
            for alert in detector.process_event(event):
                if geoip_database:
                    alert = replace(alert, geoip=get_geoip_enricher(geoip_database).lookup(alert.source_ip))
                alerts.append(alert)
                payload = _alert_dict(alert)
                dispatcher.emit(payload)
            if db and line_no % 1_000 == 0:
                flush(1_000)
    except KeyboardInterrupt:
        print(f"Stopped stdin tail; suppressed {detector.suppressed_count} alert(s).", file=sys.stderr)
    finally:
        if db:
            if events or alerts or chunk_malformed or line_no % 1_000:
                flush(line_no % 1_000)
            db.close()
    print(f"Suppressed {detector.suppressed_count} alert(s); skipped {malformed} malformed line(s).", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="clpd", description="Automata-based security log detection")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "tail"):
        cmd = sub.add_parser(command)
        cmd.add_argument("file", help="log file path (use - for stdin with tail)")
        cmd.add_argument("--format", default="auto", choices=["auto", "legacy", "access", "auth", "syslog", "json"])
        cmd.add_argument("--rules", default=None)
        cmd.add_argument("--json", action="store_true")
        cmd.add_argument("--store", action="store_true")
        cmd.add_argument("--webhook")
        cmd.add_argument("--max-keys", type=int, default=100_000)
        cmd.add_argument("--config", default=None)
        cmd.add_argument("--jsonl-file", default=None)
        cmd.add_argument("--geoip-database", default=None)
    rules_cmd = sub.add_parser("rules").add_subparsers(dest="rules_command", required=True)
    rules_cmd.add_parser("list")
    validate = rules_cmd.add_parser("validate")
    validate.add_argument("path")
    lint = rules_cmd.add_parser("lint")
    lint.add_argument("--rules", default=None)
    lint.add_argument("--samples-dir", default="tests/data")
    sub.add_parser("serve")
    blocklist = sub.add_parser("export-blocklist")
    blocklist.add_argument("--min-severity", choices=["Low", "Medium", "High", "Critical"], default="High")
    blocklist.add_argument("--rules", default=None, help="Comma-separated rule IDs")
    blocklist.add_argument("--since", default=None, help="ISO timestamp lower bound")
    blocklist.add_argument("--until", default=None, help="ISO timestamp upper bound")
    blocklist.add_argument("--format", choices=["plain", "nginx", "iptables", "nftables", "fail2ban"], default="plain")
    args = parser.parse_args(argv)
    if args.command == "serve":
        import uvicorn

        uvicorn.run("app.main:app", host=os.getenv("CLPD_HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8000")))
        return 0
    if args.command == "rules":
        if args.rules_command == "list":
            for rule in _rules(None):
                print(f"{rule.id:12} {rule.severity:8} {rule.name}")
        elif args.rules_command == "validate":
            try:
                for rule in _rules(args.path):
                    print(f"OK  {rule.id}: {rule.name}")
            except (OSError, ValueError) as exc:
                print(f"Invalid rules: {exc}", file=sys.stderr)
                return 2
        else:
            issues = lint_rules(args.samples_dir, args.rules)
            if issues:
                print("Rule lint failed:")
                for issue in issues:
                    print(f"- {issue}")
                return 2
            print(f"Rule lint passed ({len(_rules(args.rules)) if args.rules else len(load_rule_definitions())} rules).")
        return 0
    if args.command == "export-blocklist":
        runtime_config = load_config()
        allowlist = runtime_config.get("allowlist", {})
        rule_ids = [value.strip() for value in (args.rules or "").split(",") if value.strip()]
        db = Database()
        records = Repository(db).list_blocklist_candidates(args.min_severity, rule_ids or None, args.since, args.until)
        db.close()
        ips = []
        for record in records:
            address = record["ip"]
            if address in allowlist.get("ips", []):
                continue
            try:
                ip_obj = ipaddress.ip_address(address)
                if any(ip_obj in ipaddress.ip_network(cidr, strict=False) for cidr in allowlist.get("cidrs", [])):
                    continue
            except ValueError:
                continue
            ips.append(address)
        print(format_blocklist(ips, args.format))
        return 0
    loaded_rules = _rules(args.rules)
    runtime_config = load_config(args.config)
    allowlist = runtime_config.get("allowlist", {})
    geoip_database = args.geoip_database or runtime_config.get("geoip_database")
    sinks = _integration_sinks(runtime_config, args.webhook, args.jsonl_file)
    dispatcher = AlertDispatcher(sinks)
    if args.command == "tail":
        if args.file == "-":
            return _tail_stdin(args.format, loaded_rules, sinks, args.store, args.max_keys, allowlist, geoip_database)
        return _tail_file(Path(args.file), args.format, loaded_rules, sinks, args.store, args.max_keys, allowlist, geoip_database)
    with (sys.stdin if args.file == "-" else Path(args.file).open("r", encoding="utf-8", errors="replace")) as fh:
        name, events, malformed, alerts, suppressed_count = _scan_lines(fh, args.format, loaded_rules, args.max_keys, allowlist)
    if geoip_database:
        alerts = [replace(alert, geoip=get_geoip_enricher(geoip_database).lookup(alert.source_ip)) for alert in alerts]
    output = [_alert_dict(alert) for alert in alerts]
    if args.json:
        print(json.dumps({"format": name, "alerts": output, "malformed_count": len(malformed), "suppressed_count": suppressed_count}, indent=2))
    else:
        for alert in output:
            dispatcher.emit(alert)
        print(f"Scanned {len(events)} events using {name}; {len(output)} alert(s); suppressed {suppressed_count}; skipped {len(malformed)} malformed line(s).")
    if args.store:
        db = Database()
        Repository(db).save_scan(
            Path(args.file).name,
            len(events) + len(malformed),
            len(malformed),
            0,
            _stored_events(events),
            alerts,
            suppressed_count,
        )
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
