"""Alert record construction (FR-10)."""

from __future__ import annotations

from dataclasses import dataclass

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
    )
