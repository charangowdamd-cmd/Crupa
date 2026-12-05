"""Extensible parser interface and built-in access, auth, syslog and JSONL parsers."""

from __future__ import annotations

import importlib.metadata
import json
import re
from typing import Protocol, runtime_checkable

from .log_parser import LogEvent, _is_valid_ip, parse_line


@runtime_checkable
class LogParser(Protocol):
    """Parser contract. Events normalize timestamp, src_ip, user, method, path,
    status, message and raw into the compatible LogEvent model.
    """

    name: str

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        """Return a normalized event, or None for a malformed/unmatched line."""


class LegacyParser:
    name = "legacy"

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        event, _, fmt = parse_line(line, line_no)
        return event if event is not None and fmt != "malformed" else None


class AccessLogParser:
    name = "access"
    _request = re.compile(r'^"([A-Z]+)\s+(\S+)(?:\s+[^\"]*)?"\s+(\d{3})\b')

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        line = line.rstrip("\r\n")
        ip = line.split(" ", 1)[0]
        if not _is_valid_ip(ip):
            return None
        start, end = line.find("["), line.find("]")
        if start < 0 or end < start:
            return None
        match = self._request.search(line[end + 1 :].lstrip())
        if not match:
            return None
        method, path, status = match.groups()
        code = int(status)
        return LogEvent(line_no, line[start + 1 : end], ip, f"{method} {path} (HTTP {code})", line, code, path=path, method=method)


class AuthLogParser:
    name = "auth"
    _timestamp = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+\S+\s+\S+:\s*(.*)$")
    _ip = re.compile(r"\b(?:from\s+|rhost=)(\S+)")
    _user = re.compile(r"\b(?:user\s+|for\s+(?:invalid user\s+)?)([\w.-]+)|^([\w.-]+)\s*:")

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        line = line.rstrip("\r\n")
        match = self._timestamp.match(line)
        if not match:
            return None
        message = match.group(2)
        ip_match = self._ip.search(message)
        ip = ip_match.group(1) if ip_match and _is_valid_ip(ip_match.group(1)) else "unknown"
        user_match = self._user.search(message)
        user = next((part for part in user_match.groups() if part), None) if user_match else None
        return LogEvent(line_no, match.group(1), ip, message, line, user=user)


class SyslogParser:
    name = "syslog"
    _line = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(\S+)\s+\S+(?:\[\d+\])?:\s*(.*)$")

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        line = line.rstrip("\r\n")
        match = self._line.match(line)
        if not match:
            return None
        timestamp, _, message = match.groups()
        ip_match = re.search(r"\b(?:from|src=)(\S+)", message)
        ip = ip_match.group(1) if ip_match and _is_valid_ip(ip_match.group(1)) else "unknown"
        return LogEvent(line_no, timestamp, ip, message, line)


class JSONLinesParser:
    """JSONL parser with configurable dotted field names."""

    name = "json"

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = {"timestamp": "timestamp", "src_ip": "src_ip", "user": "user", "method": "method", "path": "path", "status": "status", "message": "message"}
        if mapping:
            self.mapping.update(mapping)

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        raw = line.rstrip("\r\n")
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(data, dict):
            return None
        def get(field: str):
            value = data
            for part in self.mapping[field].split("."):
                value = value.get(part) if isinstance(value, dict) else None
            return value
        timestamp, src_ip, message = get("timestamp"), get("src_ip"), get("message")
        if message is None:
            message = raw
        status = get("status")
        try:
            status_code = int(status) if status is not None else None
        except (TypeError, ValueError):
            return None
        return LogEvent(line_no, str(timestamp or ""), str(src_ip or "unknown"), str(message), raw, status_code, user=str(get("user")) if get("user") is not None else None, method=str(get("method")) if get("method") is not None else None, path=str(get("path")) if get("path") is not None else None)


class ParserRegistry:
    """Built-in and entry-point parser registry (entry point group clpd.parsers)."""

    def __init__(self, *, load_plugins: bool = True) -> None:
        self._parsers: dict[str, LogParser] = {}
        for parser in (LegacyParser(), AccessLogParser(), AuthLogParser(), SyslogParser(), JSONLinesParser()):
            self.register(parser)
        if load_plugins:
            points = importlib.metadata.entry_points()
            selected = points.select(group="clpd.parsers") if hasattr(points, "select") else points.get("clpd.parsers", [])
            for point in selected:
                parser = point.load()()
                self.register(parser)

    def register(self, parser: LogParser) -> None:
        """Register a parser instance by its stable name."""
        if not parser.name or not callable(parser.parse):
            raise ValueError("Parser must define a name and parse()")
        self._parsers[parser.name] = parser

    def get(self, name: str) -> LogParser:
        """Return a named parser."""
        try:
            return self._parsers[name]
        except KeyError as exc:
            raise ValueError(f"Unknown log format {name!r}; available: {', '.join(self.names)}") from exc

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._parsers))

    def detect(self, lines: list[str]) -> LogParser:
        """Guess a parser by the highest number of matches in a sample."""
        candidates = [p for name, p in self._parsers.items() if name != "legacy"]
        scored = [(sum(p.parse(line, i + 1) is not None for i, line in enumerate(lines)), p) for p in candidates]
        score, parser = max(scored, key=lambda item: item[0])
        return parser if score else self.get("legacy")
