"""Deterministic Finite Automaton (DFA) implementation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class DFAResult:
    """Result of running a DFA over an input symbol sequence."""

    accepted: bool
    final_state: str
    trace: list[str]


@dataclass(frozen=True)
class DFA:
    """Validated 5-tuple DFA (Q, Sigma, delta, q0, F) with a total transition function."""

    states: frozenset[str]
    alphabet: frozenset[str]
    transitions: dict[str, dict[str, str]]
    start_state: str
    accepting_states: frozenset[str]

    def __post_init__(self) -> None:
        if not self.states:
            raise ValueError("DFA states must not be empty.")
        if self.start_state not in self.states:
            raise ValueError(f"start_state {self.start_state!r} is not in states.")
        if not self.accepting_states.issubset(self.states):
            unknown = self.accepting_states - self.states
            raise ValueError(f"accepting_states contain unknown states: {sorted(unknown)}")
        if set(self.transitions.keys()) != self.states:
            missing = self.states - set(self.transitions.keys())
            extra = set(self.transitions.keys()) - self.states
            raise ValueError(
                f"Transition table must cover all states (missing={sorted(missing)}, extra={sorted(extra)})."
            )
        for state, row in self.transitions.items():
            if set(row.keys()) != self.alphabet:
                missing = self.alphabet - set(row.keys())
                extra = set(row.keys()) - self.alphabet
                raise ValueError(
                    f"Non-total or invalid transitions for state {state!r} "
                    f"(missing={sorted(missing)}, extra={sorted(extra)})."
                )
            for sym, target in row.items():
                if target not in self.states:
                    raise ValueError(
                        f"Transition ({state!r}, {sym!r}) -> {target!r} points to unknown state."
                    )

    def step(self, state: str, symbol: str) -> str:
        """Advance one transition from `state` on `symbol`."""
        if state not in self.states:
            raise ValueError(f"Unknown state: {state!r}")
        if symbol not in self.alphabet:
            raise ValueError(f"Symbol {symbol!r} not in alphabet.")
        return self.transitions[state][symbol]

    def run(self, symbols: Iterable[str]) -> DFAResult:
        """Run the DFA over `symbols` and return acceptance, final state, and state trace."""
        current = self.start_state
        trace = [current]
        for symbol in symbols:
            current = self.step(current, symbol)
            trace.append(current)
        return DFAResult(
            accepted=current in self.accepting_states,
            final_state=current,
            trace=trace,
        )

    def to_json(self) -> dict:
        """Export the 5-tuple definition as JSON-serialisable dict."""
        return {
            "type": "dfa",
            "states": sorted(self.states),
            "alphabet": sorted(self.alphabet),
            "transitions": {
                s: {sym: self.transitions[s][sym] for sym in sorted(self.alphabet)}
                for s in sorted(self.states)
            },
            "start_state": self.start_state,
            "accepting_states": sorted(self.accepting_states),
        }
