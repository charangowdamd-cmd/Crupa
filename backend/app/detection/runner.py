"""Per-IP automaton runner with LRU eviction and alert-once semantics."""

from __future__ import annotations

import heapq
import ipaddress
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import unquote

from app.automata import DFA, NFA, RegexCompiler, entered_accepting_steps
from app.parser import LogEvent, Tokenizer

from .alert_engine import Alert, build_alert
from .rule_loader import CompiledRule


@dataclass
class _RuleState:
    current_state: str | frozenset[str]
    history: deque[tuple[str, LogEvent, str | list[str]]] = field(default_factory=deque)


@dataclass
class _SequenceState:
    step: int = 0
    count: int = 0
    first_seen: datetime | None = None
    events: list[LogEvent] = field(default_factory=list)
    alerted: bool = False


def _event_time(event: LogEvent) -> datetime:
    """Parse common event timestamps; use UTC now if the source has no usable date."""
    value = event.timestamp
    if value[:3].isalpha():
        try:
            return datetime.strptime(f"{datetime.now(timezone.utc).year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            pass
    return datetime.now(timezone.utc)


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
        allowlist: dict[str, list[str]] | None = None,
    ) -> None:
        if max_ips < 1:
            raise ValueError("max_ips must be >= 1")
        if buffer_size < 1:
            raise ValueError("buffer_size must be >= 1")

        self.rules = [r for r in rules if r.enabled]
        self.stateful_rules = [r for r in self.rules if r.rule_type == "sequence"]
        self.sequence_rules = [r for r in self.rules if r.scope == "sequence" and r.rule_type != "sequence"]
        self.line_rules = [r for r in self.rules if r.scope == "line"]
        self.tokenizer = tokenizer or Tokenizer()
        self.max_ips = max_ips
        self.buffer_size = buffer_size
        self._compiler = RegexCompiler()
        self.allowlist = allowlist or {}
        self.suppressed_count = 0
        self._stateful: OrderedDict[tuple[str, str], _SequenceState] = OrderedDict()
        self._expiry: list[tuple[float, tuple[str, str]]] = []
        self._line_matchers: dict[str, DFA] = {r.id: r.automaton for r in self.line_rules if isinstance(r.automaton, DFA)}
        for rule in self.stateful_rules:
            for step in rule.raw_definition["steps"]:
                if step.get("pattern"):
                    self._line_matchers[f"{rule.id}:{id(step)}"] = self._compiler.compile(step["pattern"], ignore_case=step.get("ignore_case", True), search_mode=True)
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

        # Bounded per-(rule,key) sequence states. Matchers use the DFA compiler, as line rules do.
        expired_before = _event_time(event)
        while self._expiry and self._expiry[0][0] <= expired_before.timestamp():
            _, expired_key = heapq.heappop(self._expiry)
            expired_state = self._stateful.get(expired_key)
            if expired_state and expired_state.first_seen and all(
                rule.id != expired_key[0] or
                expired_state.first_seen.timestamp() + float(rule.raw_definition["window_seconds"]) <= expired_before.timestamp()
                for rule in self.stateful_rules
            ):
                self._stateful.pop(expired_key, None)
        for rule in self.stateful_rules:
            definition = rule.raw_definition
            group_field = definition.get("group_by", "src_ip")
            key_value = {"src_ip": event.source_ip, "source_ip": event.source_ip, "user": event.user or "unknown"}.get(group_field, getattr(event, group_field, None) or "unknown")
            state_key = (rule.id, str(key_value))
            state = self._stateful.get(state_key, _SequenceState())
            now = _event_time(event)
            if state.first_seen and (now - state.first_seen).total_seconds() > definition["window_seconds"]:
                state = _SequenceState()
            steps = definition["steps"]
            if not state.alerted:
                step = steps[state.step]
                matcher_id = step.get("rule_id")
                if matcher_id:
                    matcher = self._line_matchers.get(matcher_id)
                else:
                    matcher = self._line_matchers[f"{rule.id}:{id(step)}"]
                matched = bool(matcher and (self._compiler.search(matcher, event.raw) or self._compiler.search(matcher, event.message)))
                if matched:
                    if state.first_seen is None:
                        state.first_seen = now
                        heapq.heappush(self._expiry, (now.timestamp() + float(definition["window_seconds"]), state_key))
                    state.count += 1
                    state.events.append(event)
                    if state.count >= step.get("min_count", 1):
                        state.step += 1
                        state.count = 0
                        if state.step == len(steps):
                            state.alerted = True
                            alert = Alert(rule.id, rule.name, rule.severity, str(key_value), "", [f"step_{i + 1}" for i in range(len(steps))], [ev.line_no for ev in state.events], [ev.raw for ev in state.events], rule.description or rule.name, [{"step": i + 1, "line_no": ev.line_no, "timestamp": ev.timestamp, "raw": ev.raw} for i, ev in enumerate(state.events)], rule.tags or [])
                            if self._is_allowlisted(alert):
                                self.suppressed_count += 1
                            else:
                                alerts.append(alert)
            self._stateful[state_key] = state
            self._stateful.move_to_end(state_key)
            while len(self._stateful) > self.max_ips * max(1, len(self.stateful_rules)):
                self._stateful.popitem(last=False)
        heap_limit = 2 * self.max_ips * max(1, len(self.stateful_rules))
        if len(self._expiry) > heap_limit:
            rule_windows = {rule.id: float(rule.raw_definition["window_seconds"]) for rule in self.stateful_rules}
            self._expiry = [
                (state.first_seen.timestamp() + rule_windows[key[0]], key)
                for key, state in self._stateful.items()
                if state.first_seen is not None
            ]
            heapq.heapify(self._expiry)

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
                alert = build_alert(
                        rule=rule,
                        source_ip=ip,
                        symbols=[symbol],
                        state_trace=[rule.automaton.start_state],
                        events=[event],
                    )
                if self._is_allowlisted(alert):
                    self.suppressed_count += 1
                else:
                    alerts.append(alert)

        return alerts

    def _is_allowlisted(self, alert: Alert) -> bool:
        """Match configured IP/CIDR, user, or path allowlist entries."""
        ip_value = alert.source_ip
        if ip_value in self.allowlist.get("ips", []):
            return True
        try:
            address = ipaddress.ip_address(ip_value)
        except ValueError:
            address = None
        for network in self.allowlist.get("cidrs", []):
            try:
                if address and address in ipaddress.ip_network(network, strict=False):
                    return True
            except ValueError:
                continue
        content = "\n".join(alert.raw_lines).lower()
        return any(value.lower() in content for value in self.allowlist.get("users", []) + self.allowlist.get("paths", []))
