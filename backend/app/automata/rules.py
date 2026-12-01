"""Automata constructors for rules R1-R4 and trace entry helper."""

from __future__ import annotations

from typing import Sequence

from .dfa import DFA
from .nfa import NFA

SIGMA = frozenset({"S", "F", "D", "I", "T", "N"})


def build_r1_dfa(k: int = 3) -> DFA:
    """R1: Sigma* F^k — ends with at least k consecutive failed logins (F)."""
    if k < 1:
        raise ValueError("Threshold k must be >= 1")
    states = frozenset(f"q{i}" for i in range(k + 1))
    transitions: dict[str, dict[str, str]] = {}
    for i in range(k):
        transitions[f"q{i}"] = {
            s: (f"q{i + 1}" if s == "F" else "q0") for s in SIGMA
        }
    transitions[f"q{k}"] = {s: (f"q{k}" if s == "F" else "q0") for s in SIGMA}
    return DFA(
        states=states,
        alphabet=SIGMA,
        transitions=transitions,
        start_state="q0",
        accepting_states=frozenset({f"q{k}"}),
    )


def build_r2_dfa(k: int = 3) -> DFA:
    """R2: At least k denied-access events (D) since the last login success (S)."""
    if k < 1:
        raise ValueError("Threshold k must be >= 1")
    states = frozenset(f"q{i}" for i in range(k + 1))
    transitions: dict[str, dict[str, str]] = {}
    for i in range(k):
        transitions[f"q{i}"] = {
            s: (f"q{i + 1}" if s == "D" else ("q0" if s == "S" else f"q{i}"))
            for s in SIGMA
        }
    transitions[f"q{k}"] = {
        s: ("q0" if s == "S" else f"q{k}") for s in SIGMA
    }
    return DFA(
        states=states,
        alphabet=SIGMA,
        transitions=transitions,
        start_state="q0",
        accepting_states=frozenset({f"q{k}"}),
    )


def build_r3_nfa() -> NFA:
    """R3: Sigma* F N* (D | I) — failed login followed by D or I with only N between (no loop on q2)."""
    return NFA(
        states=frozenset({"q0", "q1", "q2"}),
        alphabet=SIGMA,
        transitions={
            "q0": {
                **{s: frozenset({"q0"}) for s in SIGMA},
                "F": frozenset({"q0", "q1"}),
            },
            "q1": {
                "N": frozenset({"q1"}),
                "D": frozenset({"q2"}),
                "I": frozenset({"q2"}),
            },
        },
        start_state="q0",
        accepting_states=frozenset({"q2"}),
    )


def build_r4_dfa(k: int = 3) -> DFA:
    """R4: Sigma* F^k F* S — login success immediately after >= k consecutive F events."""
    if k < 1:
        raise ValueError("Threshold k must be >= 1")
    states = frozenset(f"q{i}" for i in range(k + 2))
    transitions: dict[str, dict[str, str]] = {}
    for i in range(k):
        transitions[f"q{i}"] = {
            s: (f"q{i + 1}" if s == "F" else "q0") for s in SIGMA
        }
    transitions[f"q{k}"] = {
        s: (f"q{k}" if s == "F" else (f"q{k + 1}" if s == "S" else "q0"))
        for s in SIGMA
    }
    transitions[f"q{k + 1}"] = {
        s: ("q1" if s == "F" else "q0") for s in SIGMA
    }
    return DFA(
        states=states,
        alphabet=SIGMA,
        transitions=transitions,
        start_state="q0",
        accepting_states=frozenset({f"q{k + 1}"}),
    )


def entered_accepting_steps(
    trace: Sequence[str] | Sequence[frozenset[str]],
    accepting_states: frozenset[str],
) -> list[int]:
    """Return 1-based step indices where `trace` first enters `accepting_states` from a non-accepting entry."""
    def _is_accepting(entry: str | frozenset[str]) -> bool:
        if isinstance(entry, frozenset):
            return bool(entry & accepting_states)
        return entry in accepting_states

    return [
        i
        for i in range(1, len(trace))
        if not _is_accepting(trace[i - 1]) and _is_accepting(trace[i])
    ]
