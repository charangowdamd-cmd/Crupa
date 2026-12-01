"""Non-deterministic Finite Automaton (NFA) with epsilon transitions and subset construction."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable

from .dfa import DFA

EPSILON = ""


@dataclass(frozen=True)
class NFAResult:
    """Result of running an NFA over an input symbol sequence."""

    accepted: bool
    final_states: frozenset[str]
    trace: list[frozenset[str]]


@dataclass(frozen=True)
class NFA:
    """5-tuple NFA (Q, Sigma, delta, q0, F) supporting epsilon transitions."""

    states: frozenset[str]
    alphabet: frozenset[str]
    transitions: dict[str, dict[str, frozenset[str]]]
    start_state: str
    accepting_states: frozenset[str]

    def __post_init__(self) -> None:
        if not self.states:
            raise ValueError("NFA states must not be empty.")
        if EPSILON in self.alphabet:
            raise ValueError("EPSILON ('') must not be in NFA alphabet.")
        if self.start_state not in self.states:
            raise ValueError(f"start_state {self.start_state!r} is not in states.")
        if not self.accepting_states.issubset(self.states):
            unknown = self.accepting_states - self.states
            raise ValueError(f"accepting_states contain unknown states: {sorted(unknown)}")
        valid_symbols = self.alphabet | {EPSILON}
        for state, row in self.transitions.items():
            if state not in self.states:
                raise ValueError(f"Unknown state in transitions: {state!r}")
            for sym, targets in row.items():
                if sym not in valid_symbols:
                    raise ValueError(f"Invalid transition symbol {sym!r} in state {state!r}")
                if not targets.issubset(self.states):
                    unknown = targets - self.states
                    raise ValueError(
                        f"Transition ({state!r}, {sym!r}) points to unknown states: {sorted(unknown)}"
                    )

    def epsilon_closure(self, states: Iterable[str]) -> frozenset[str]:
        """Return all states reachable from `states` using zero or more epsilon transitions."""
        closure = set(states)
        queue = deque(closure)
        while queue:
            state = queue.popleft()
            for nxt in self.transitions.get(state, {}).get(EPSILON, frozenset()):
                if nxt not in closure:
                    closure.add(nxt)
                    queue.append(nxt)
        return frozenset(closure)

    def step(self, current_states: frozenset[str], symbol: str) -> frozenset[str]:
        """Advance one symbol from `current_states` and take the epsilon-closure."""
        if symbol not in self.alphabet:
            raise ValueError(f"Symbol {symbol!r} not in alphabet.")
        next_states: set[str] = set()
        for state in current_states:
            next_states.update(self.transitions.get(state, {}).get(symbol, frozenset()))
        return self.epsilon_closure(next_states)

    def run(self, symbols: Iterable[str]) -> NFAResult:
        """Simulate the NFA, tracking and returning the active state-set at each step."""
        current = self.epsilon_closure({self.start_state})
        trace = [current]
        for symbol in symbols:
            current = self.step(current, symbol)
            trace.append(current)
        return NFAResult(
            accepted=bool(current & self.accepting_states),
            final_states=current,
            trace=trace,
        )

    def to_dfa(self, max_states: int = 2048) -> DFA:
        """Convert this NFA to an equivalent total DFA via subset construction."""
        start_set = self.epsilon_closure({self.start_state})
        subset_to_name: dict[frozenset[str], str] = {start_set: "q0"}
        queue: deque[frozenset[str]] = deque([start_set])
        dfa_transitions: dict[str, dict[str, str]] = {}
        accepting: set[str] = set()
        sorted_alphabet = sorted(self.alphabet)

        while queue:
            subset = queue.popleft()
            state_name = subset_to_name[subset]
            if subset & self.accepting_states:
                accepting.add(state_name)

            row: dict[str, str] = {}
            for sym in sorted_alphabet:
                target_subset = self.step(subset, sym)
                if target_subset not in subset_to_name:
                    if len(subset_to_name) >= max_states:
                        raise ValueError(
                            f"Subset construction exceeded max_states={max_states}"
                        )
                    subset_to_name[target_subset] = f"q{len(subset_to_name)}"
                    queue.append(target_subset)
                row[sym] = subset_to_name[target_subset]
            dfa_transitions[state_name] = row

        return DFA(
            states=frozenset(subset_to_name.values()),
            alphabet=self.alphabet,
            transitions=dfa_transitions,
            start_state="q0",
            accepting_states=frozenset(accepting),
        )

    def to_json(self) -> dict:
        """Export the NFA definition as a JSON-serialisable dict."""
        return {
            "type": "nfa",
            "states": sorted(self.states),
            "alphabet": sorted(self.alphabet),
            "transitions": {
                s: {
                    sym: sorted(targets)
                    for sym, targets in sorted(self.transitions.get(s, {}).items())
                    if targets
                }
                for s in sorted(self.states)
            },
            "start_state": self.start_state,
            "accepting_states": sorted(self.accepting_states),
        }
