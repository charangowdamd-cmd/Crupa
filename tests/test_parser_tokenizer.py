"""Tests for streaming log parser, malformed-line fuzzing, and Sigma tokenizer."""

import io
import random
from pathlib import Path

from app.parser import LogEvent, Tokenizer, parse_file, parse_stream


def test_parse_all_three_formats_in_file_order():
    lines = [
        "[2026-12-01 12:00:05] 192.168.1.10 - User login successful\n",
        "[12:00:01] Background task started\n",
        '10.0.0.5 - - [01/Dec/2026:12:00:02 +0000] "GET /admin HTTP/1.1" 403 512\n',
    ]
    res = parse_stream(lines)
    assert res.total_lines == 3
    assert res.malformed_count == 0
    assert res.detected_format == "mixed"
    assert [e.line_no for e in res.events] == [1, 2, 3]
    assert res.events[0].source_ip == "192.168.1.10"
    assert res.events[1].source_ip == "unknown"
    assert res.events[2].source_ip == "10.0.0.5"
    assert res.events[2].status_code == 403


def test_blank_and_malformed_lines_counted_never_crash():
    lines = [
        "\n",
        "   \r\n",
        "garbage without brackets or ip\n",
        "[2026-12-01 10:00:00] not_an_ip - hello\n",
        "[2026-12-01 10:00:01] 192.168.1.1 - User login failed\n",
    ]
    res = parse_stream(lines)
    assert res.total_lines == 5
    assert res.malformed_count == 4
    assert [m.line_no for m in res.malformed] == [1, 2, 3, 4]
    assert len(res.events) == 1
    assert res.events[0].line_no == 5

    # Binary / random-bytes fuzzing with utf-8 replace decoding never raises
    rng = random.Random(99)
    raw_bytes = bytes(rng.randint(0, 255) for _ in range(2048))
    stream = io.TextIOWrapper(io.BytesIO(raw_bytes), encoding="utf-8", errors="replace")
    fuzz_res = parse_stream(stream)
    assert fuzz_res.total_lines >= 1


def test_parse_file_oserror_branch(monkeypatch):
    def raise_oserror(self, *args, **kwargs):
        raise OSError("simulated permission denied")

    monkeypatch.setattr(Path, "open", raise_oserror)
    res = parse_file("nonexistent_or_locked.log")
    assert res.malformed_count == 1
    assert "io_error" in res.malformed[0].reason


def test_tokenizer_precedence_and_percent_decoding():
    tok = Tokenizer()

    def make_ev(raw: str, status: int | None = None) -> LogEvent:
        return LogEvent(1, "10:00:00", "1.2.3.4", raw, raw, status_code=status)

    # I > T > D > F > S > N
    assert tok.tokenize(make_ev("UNION SELECT ../../ Access denied Login failed Login successful")) == "I"
    assert tok.tokenize(make_ev("../../ Access denied Login failed Login successful")) == "T"
    assert tok.tokenize(make_ev("Access denied Login failed Login successful")) == "D"
    assert tok.tokenize(make_ev("Login failed Login successful")) == "F"
    assert tok.tokenize(make_ev("Login successful")) == "S"
    assert tok.tokenize(make_ev("Routine health check")) == "N"

    # Percent-encoded inputs (decoded once)
    assert tok.tokenize(make_ev("GET /search?q=1%20union%20select%201")) == "I"
    assert tok.tokenize(make_ev("GET /files/%2e%2e%2fetc/passwd")) == "T"
    assert tok.tokenize(make_ev("GET /files/..%2fetc/passwd")) == "T"

    # HTTP status mapping
    assert tok.tokenize(make_ev('10.0.0.1 - - [ts] "GET /login" 401 0', status=401)) == "F"
    assert tok.tokenize(make_ev('10.0.0.1 - - [ts] "GET /admin" 403 0', status=403)) == "D"
