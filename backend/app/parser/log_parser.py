"""Streaming log parser supporting 3 log formats with malformed-line capture."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class LogEvent:
    """Single parsed log line."""

    line_no: int
    timestamp: str
    source_ip: str
    message: str
    raw: str
    status_code: int | None = None
    user: str | None = None
    method: str | None = None
    path: str | None = None


@dataclass(frozen=True)
class MalformedLine:
    """Record of a blank or unparseable log line."""

    line_no: int
    raw: str
    reason: str


@dataclass
class ParseResult:
    """Aggregated result of streaming a log source."""

    events: list[LogEvent] = field(default_factory=list)
    malformed: list[MalformedLine] = field(default_factory=list)
    total_lines: int = 0
    malformed_count: int = 0
    detected_format: str = "unknown"


def _is_valid_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def _parse_simple_or_time_only(line: str, line_no: int) -> tuple[LogEvent | None, str | None]:
    """Parse '[YYYY-MM-DD HH:MM:SS] IP - message' or '[HH:MM:SS] message'."""
    if not line.startswith("["):
        return None, None
    close_idx = line.find("]")
    if close_idx <= 1:
        return None, None
    ts = line[1:close_idx].strip()
    rest = line[close_idx + 1 :].lstrip()

    # Format 1: [YYYY-MM-DD HH:MM:SS] IP - message
    if len(ts) == 19 and ts[4] == "-" and ts[7] == "-" and ts[10] == " " and ts[13] == ":" and ts[16] == ":":
        if not rest:
            return None, "missing_message"
        parts = rest.split(" - ", 1)
        if len(parts) != 2:
            return None, "missing_ip_separator"
        ip_part = parts[0].strip()
        msg_part = parts[1].strip()
        if not _is_valid_ip(ip_part):
            return None, "invalid_ip"
        if not msg_part:
            return None, "empty_message"
        return LogEvent(
            line_no=line_no,
            timestamp=ts,
            source_ip=ip_part,
            message=msg_part,
            raw=line,
        ), "simple"

    # Format 2: [HH:MM:SS] message
    if len(ts) == 8 and ts[2] == ":" and ts[5] == ":":
        if not rest:
            return None, "empty_message"
        return LogEvent(
            line_no=line_no,
            timestamp=ts,
            source_ip="unknown",
            message=rest,
            raw=line,
        ), "time_only"

    return None, "invalid_timestamp"


def _parse_access_log(line: str, line_no: int) -> tuple[LogEvent | None, str | None]:
    """Parse Apache/Nginx common/combined log: IP - user [ts] "REQ" STATUS SIZE ..."""
    first_space = line.find(" ")
    if first_space <= 0:
        return None, None
    ip_part = line[:first_space]
    if not _is_valid_ip(ip_part):
        return None, None

    lbracket = line.find("[", first_space)
    rbracket = line.find("]", lbracket + 1) if lbracket != -1 else -1
    if lbracket == -1 or rbracket == -1:
        return None, "missing_access_timestamp"
    ts = line[lbracket + 1 : rbracket].strip()

    q1 = line.find('"', rbracket + 1)
    q2 = line.find('"', q1 + 1) if q1 != -1 else -1
    if q1 == -1 or q2 == -1:
        return None, "missing_request_quotes"
    request = line[q1 + 1 : q2]

    after_req = line[q2 + 1 :].strip().split()
    if not after_req:
        return None, "missing_status_code"
    try:
        status_code = int(after_req[0])
    except ValueError:
        return None, "invalid_status_code"

    message = f"{request} (HTTP {status_code})"
    return LogEvent(
        line_no=line_no,
        timestamp=ts,
        source_ip=ip_part,
        message=message,
        raw=line,
        status_code=status_code,
    ), "access"


def parse_line(raw_line: str, line_no: int) -> tuple[LogEvent | None, MalformedLine | None, str]:
    """Parse a single line without raising; returns (event, malformed, format_tag)."""
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        return None, MalformedLine(line_no=line_no, raw=line, reason="blank_line"), "malformed"

    if line.startswith("["):
        ev, fmt = _parse_simple_or_time_only(line, line_no)
        if ev is not None and fmt is not None:
            return ev, None, fmt
        reason = fmt or "unrecognized_bracket_format"
        return None, MalformedLine(line_no=line_no, raw=line, reason=reason), "malformed"

    ev, fmt = _parse_access_log(line, line_no)
    if ev is not None and fmt is not None:
        return ev, None, fmt
    reason = fmt or "unrecognized_format"
    return None, MalformedLine(line_no=line_no, raw=line, reason=reason), "malformed"


def iter_parsed_lines(lines: Iterable[str]) -> Iterable[tuple[LogEvent | None, MalformedLine | None, str]]:
    """Stream-parse an iterable of lines in file order."""
    for idx, raw_line in enumerate(lines, start=1):
        yield parse_line(raw_line, idx)


def parse_stream(lines: Iterable[str]) -> ParseResult:
    """Parse an iterable of log lines in file order without raising."""
    result = ParseResult()
    formats_seen: set[str] = set()
    for ev, mal, fmt in iter_parsed_lines(lines):
        result.total_lines += 1
        if ev is not None:
            result.events.append(ev)
            formats_seen.add(fmt)
        elif mal is not None:
            result.malformed.append(mal)
            result.malformed_count += 1

    if len(formats_seen) == 1:
        result.detected_format = next(iter(formats_seen))
    elif len(formats_seen) > 1:
        result.detected_format = "mixed"
    return result


def parse_file(path: Path | str) -> ParseResult:
    """Stream-parse a log file from disk, replacing invalid UTF-8 bytes safely."""
    p = Path(path)
    try:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            return parse_stream(fh)
    except OSError as exc:
        return ParseResult(
            malformed=[MalformedLine(line_no=0, raw="", reason=f"io_error: {exc}")],
            malformed_count=1,
        )
