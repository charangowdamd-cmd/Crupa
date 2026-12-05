"""Alert record construction (FR-10)."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.parser import LogEvent

from .rule_loader import CompiledRule


@dataclass(frozen=True)
class Alert:
    """Explainable detection alert emitted by PerIPDetector."""

    rule_id: str
    rule_name: str
    severity: str
    source_ip: str
    matched_symbol_sequence: str
    state_trace: list[str] | list[list[str]]
    line_numbers: list[int]
    raw_lines: list[str]
    description: str
    trace: list[dict[str, object]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    geoip: dict[str, object] | None = None


def build_alert(
    rule: CompiledRule,
    source_ip: str,
    symbols: list[str],
    state_trace: list[str] | list[list[str]],
    events: list[LogEvent],
) -> Alert:
    """Create an Alert record from a triggered rule and its buffered trace/events."""
    return Alert(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        source_ip=source_ip,
        matched_symbol_sequence="".join(symbols),
        state_trace=state_trace,
        line_numbers=[ev.line_no for ev in events],
        raw_lines=[ev.raw for ev in events],
        description=rule.description or rule.name,
        trace=(
            [
                {"state": "match", "line_no": events[0].line_no, "timestamp": events[0].timestamp}
            ]
            if events and rule.scope == "line"
            else [
                {"state": state, "line_no": events[min(i, len(events) - 1)].line_no, "timestamp": events[min(i, len(events) - 1)].timestamp}
                for i, state in enumerate(state_trace[1:])
            ]
            if events
            else []
        ),
        tags=rule.tags or [],
    )
