"""Rule JSON validation and automaton compilation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.automata import (
    DFA,
    NFA,
    SIGMA,
    RegexCompiler,
    RegexSyntaxError,
    build_r1_dfa,
    build_r2_dfa,
)

VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
VALID_TYPES = frozenset({"dfa", "nfa", "regex", "sequence"})
VALID_SCOPES = frozenset({"sequence", "line"})


class RuleValidationError(ValueError):
    """Raised when a rule JSON definition is invalid."""


@dataclass(frozen=True)
class CompiledRule:
    """Validated rule paired with its compiled DFA or NFA."""

    id: str
    name: str
    description: str
    rule_type: str
    scope: str
    severity: str
    enabled: bool
    automaton: DFA | NFA | None
    raw_definition: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    false_positive_note: str = ""


def _build_template_dfa(defn: dict[str, Any]) -> DFA:
    template = defn.get("template")
    threshold = defn.get("threshold")
    if not isinstance(threshold, int) or threshold < 1:
        raise RuleValidationError("Template 'threshold' must be an integer >= 1")

    if template == "consecutive_symbol":
        symbol = defn.get("symbol")
        if symbol not in SIGMA:
            raise RuleValidationError(f"Unknown symbol {symbol!r} in consecutive_symbol template")
        if symbol == "F":
            return build_r1_dfa(k=threshold)
        states = frozenset(f"q{i}" for i in range(threshold + 1))
        transitions = {
            f"q{i}": {s: (f"q{i + 1}" if s == symbol else "q0") for s in SIGMA}
            for i in range(threshold)
        }
        transitions[f"q{threshold}"] = {
            s: (f"q{threshold}" if s == symbol else "q0") for s in SIGMA
        }
        return DFA(states, SIGMA, transitions, "q0", frozenset({f"q{threshold}"}))

    if template == "count_without_reset":
        symbol = defn.get("symbol")
        reset_symbol = defn.get("reset_symbol")
        if symbol not in SIGMA or reset_symbol not in SIGMA or symbol == reset_symbol:
            raise RuleValidationError("Invalid 'symbol' or 'reset_symbol' in count_without_reset template")
        if symbol == "D" and reset_symbol == "S":
            return build_r2_dfa(k=threshold)
        states = frozenset(f"q{i}" for i in range(threshold + 1))
        transitions = {
            f"q{i}": {
                s: (f"q{i + 1}" if s == symbol else ("q0" if s == reset_symbol else f"q{i}"))
                for s in SIGMA
            }
            for i in range(threshold)
        }
        transitions[f"q{threshold}"] = {
            s: ("q0" if s == reset_symbol else f"q{threshold}") for s in SIGMA
        }
        return DFA(states, SIGMA, transitions, "q0", frozenset({f"q{threshold}"}))

    raise RuleValidationError(f"Unknown DFA template: {template!r}")


def compile_rule(rule_dict: dict[str, Any]) -> CompiledRule:
    """Validate a rule dictionary and compile its underlying automaton."""
    for req in ("id", "name", "type", "scope", "severity", "enabled", "definition"):
        if req not in rule_dict:
            raise RuleValidationError(f"Missing required rule field: {req!r}")

    rule_id = str(rule_dict["id"]).strip()
    name = str(rule_dict["name"]).strip()
    if not rule_id or not name:
        raise RuleValidationError("Rule 'id' and 'name' must be non-empty")

    rule_type = rule_dict["type"]
    scope = rule_dict["scope"]
    severity = rule_dict["severity"]
    enabled = rule_dict["enabled"]
    defn = rule_dict["definition"]

    if rule_type not in VALID_TYPES:
        raise RuleValidationError(f"Invalid rule type {rule_type!r}")
    if scope not in VALID_SCOPES:
        raise RuleValidationError(f"Invalid rule scope {scope!r}")
    if severity not in VALID_SEVERITIES:
        raise RuleValidationError(f"Invalid severity {severity!r}")
    if not isinstance(enabled, bool):
        raise RuleValidationError("Rule 'enabled' must be a boolean")
    if not isinstance(defn, dict):
        raise RuleValidationError("Rule 'definition' must be a JSON object")

    if rule_type == "regex" and scope != "line":
        raise RuleValidationError("Regex rules must use scope 'line'")
    if rule_type == "sequence" and scope != "sequence":
        raise RuleValidationError("Sequence rules must use scope 'sequence'")
    if rule_type in ("dfa", "nfa") and scope != "sequence":
        raise RuleValidationError("DFA and NFA rules must use scope 'sequence'")

    try:
        if rule_type == "sequence":
            steps = defn.get("steps")
            if not isinstance(steps, list) or not steps:
                raise RuleValidationError("Sequence rule requires a non-empty 'steps' list")
            if not isinstance(defn.get("group_by", "src_ip"), str) or not defn.get("group_by", "src_ip"):
                raise RuleValidationError("Sequence 'group_by' must be a non-empty field name")
            if not isinstance(defn.get("window_seconds"), (int, float)) or defn["window_seconds"] <= 0:
                raise RuleValidationError("Sequence 'window_seconds' must be > 0")
            for index, step in enumerate(steps, start=1):
                if not isinstance(step, dict) or not (step.get("rule_id") or step.get("pattern")):
                    raise RuleValidationError(f"Sequence step {index} requires 'rule_id' or 'pattern'")
                count = step.get("min_count", 1)
                if not isinstance(count, int) or count < 1:
                    raise RuleValidationError(f"Sequence step {index} min_count must be >= 1")
            automaton = None
        elif rule_type == "dfa":
            if "template" in defn:
                automaton: DFA | NFA = _build_template_dfa(defn)
            else:
                automaton = DFA(
                    states=frozenset(defn["states"]),
                    alphabet=frozenset(defn["alphabet"]),
                    transitions=defn["transitions"],
                    start_state=defn["start_state"],
                    accepting_states=frozenset(defn["accepting_states"]),
                )
        elif rule_type == "nfa":
            raw_trans = {
                st: {sym: frozenset(targets) for sym, targets in row.items()}
                for st, row in defn["transitions"].items()
            }
            automaton = NFA(
                states=frozenset(defn["states"]),
                alphabet=frozenset(defn["alphabet"]),
                transitions=raw_trans,
                start_state=defn["start_state"],
                accepting_states=frozenset(defn["accepting_states"]),
            )
        else:
            pattern = defn.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                raise RuleValidationError("Regex rule requires a non-empty 'pattern'")
            ignore_case = bool(defn.get("ignore_case", True))
            automaton = RegexCompiler().compile(pattern, ignore_case=ignore_case, search_mode=True)
    except (KeyError, TypeError, ValueError, RegexSyntaxError) as exc:
        if isinstance(exc, RuleValidationError):
            raise
        raise RuleValidationError(f"Invalid definition for rule {rule_id!r}: {exc}") from exc

    return CompiledRule(
        id=rule_id,
        name=name,
        description=str(rule_dict.get("description", "")),
        rule_type=rule_type,
        scope=scope,
        severity=severity,
        enabled=enabled,
        automaton=automaton,
        raw_definition=defn,
        tags=list(rule_dict.get("tags", defn.get("tags", []))),
        references=list(rule_dict.get("references", [])),
        false_positive_note=str(rule_dict.get("false_positive_note", "")),
    )


def load_rules_from_file(path: Path | str) -> list[CompiledRule]:
    """Load and validate a JSON array of rules from disk."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise RuleValidationError("Rules file must contain a JSON rule or array of rules")
    return [compile_rule(item) for item in data]
