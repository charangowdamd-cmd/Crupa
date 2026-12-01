"""Per-IP automaton runner with LRU eviction and alert-once semantics."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote

from app.automata import DFA, NFA, RegexCompiler, entered_accepting_steps
from app.parser import LogEvent, Tokenizer

from .alert_engine import Alert, build_alert
from .rule_loader import CompiledRule


@dataclass
class _RuleState:
    current_state: str | frozenset[str]
    history: deque[tuple[str, LogEvent, str | list[str]]] = field(default_factory=deque)


class PerIPDetector:
    """Run sequence rules per source IP (with LRU eviction) and line rules per event.

    Note: when the number of tracked IPs exceeds `max_ips`, the least-recently-used
    IP's automaton state and line history buffer are evicted and lost.
    """

    def __init__(
        self,
        rules: list[CompiledRule],
        tokenizer: Tokenizer | None = None,
        max_ips: int = 100_000,
        buffer_size: int = 20,
    ) -> None:
        if max_ips < 1:
            raise ValueError("max_ips must be >= 1")
        if buffer_size < 1:
            raise ValueError("buffer_size must be >= 1")

        self.rules = [r for r in rules if r.enabled]
        self.sequence_rules = [r for r in self.rules if r.scope == "sequence"]
        self.line_rules = [r for r in self.rules if r.scope == "line"]
        self.tokenizer = tokenizer or Tokenizer()
        self.max_ips = max_ips
        self.buffer_size = buffer_size
        self._compiler = RegexCompiler()
        # LRU map: source_ip -> {rule_id: _RuleState}
        self._ip_states: OrderedDict[str, dict[str, _RuleState]] = OrderedDict()

    def _get_or_create_ip_states(self, ip: str) -> dict[str, _RuleState]:
        if ip in self._ip_states:
            self._ip_states.move_to_end(ip)
            return self._ip_states[ip]

        if len(self._ip_states) >= self.max_ips:
            # Evict least-recently-used IP; its automaton state and buffer are lost.
            self._ip_states.popitem(last=False)

        states: dict[str, _RuleState] = {}
        for rule in self.sequence_rules:
            if isinstance(rule.automaton, DFA):
                init_state: str | frozenset[str] = rule.automaton.start_state
            else:
                init_state = rule.automaton.epsilon_closure({rule.automaton.start_state})
            states[rule.id] = _RuleState(
                current_state=init_state,
                history=deque(maxlen=self.buffer_size),
            )
        self._ip_states[ip] = states
        return states

    def process_event(self, event: LogEvent) -> list[Alert]:
        """Tokenize `event`, advance per-IP sequence automata and line regexes, return new Alerts."""
        symbol = self.tokenizer.tokenize(event)
        ip = event.source_ip
        ip_states = self._get_or_create_ip_states(ip)
        alerts: list[Alert] = []

        # 1. Sequence rules (DFA / NFA) per (ip, rule_id)
        for rule in self.sequence_rules:
            rs = ip_states[rule.id]
            prev_state = rs.current_state
            automaton = rule.automaton

            if isinstance(automaton, DFA):
                assert isinstance(prev_state, str)
                next_state: str | frozenset[str] = automaton.step(prev_state, symbol)
                trace_entry: str | list[str] = next_state  # type: ignore[assignment]
                init_trace_entry: str | list[str] = automaton.start_state
            else:
                assert isinstance(automaton, NFA)
                assert isinstance(prev_state, frozenset)
                next_state = automaton.step(prev_state, symbol)
                trace_entry = sorted(next_state)
                init_trace_entry = sorted(automaton.epsilon_closure({automaton.start_state}))

            rs.current_state = next_state
            rs.history.append((symbol, event, trace_entry))

            # Alert-once: fire only on the step that enters accepting from non-accepting
            if entered_accepting_steps([prev_state, next_state], automaton.accepting_states):
                hist_items = list(rs.history)
                syms = [item[0] for item in hist_items]
                evs = [item[1] for item in hist_items]
                if isinstance(automaton, DFA):
                    trace: list[str] | list[list[str]] = [
                        str(init_trace_entry),
                        *[str(item[2]) for item in hist_items],
                    ]
                else:
                    trace = [
                        list(init_trace_entry),  # type: ignore[arg-type]
                        *[list(item[2]) for item in hist_items],  # type: ignore[arg-type]
                    ]
                alerts.append(build_alert(rule, ip, syms, trace, evs))

        # 2. Line-scope regex rules (run on raw line and once-percent-decoded copy)
        decoded = unquote(event.raw)
        candidates = (event.raw, decoded) if decoded != event.raw else (event.raw,)
        for rule in self.line_rules:
            assert isinstance(rule.automaton, DFA)
            if any(self._compiler.search(rule.automaton, text) for text in candidates):
                alerts.append(
                    build_alert(
                        rule=rule,
                        source_ip=ip,
                        symbols=[symbol],
                        state_trace=[rule.automaton.start_state],
                        events=[event],
                    )
                )

        return alerts
