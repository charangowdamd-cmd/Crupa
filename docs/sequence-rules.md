# Stateful sequence rules

A sequence rule is a JSON object with `type` and `scope` set to `sequence`. It keeps independent progress for each value named by `group_by`, and expires progress after `window_seconds` from the first matching step.

```json
{
  "id": "SEQ-SSH-COMPROMISE",
  "name": "SSH brute force then successful login",
  "description": "Five SSH failures followed by success from one source.",
  "type": "sequence",
  "scope": "sequence",
  "severity": "Critical",
  "enabled": true,
  "definition": {
    "group_by": "src_ip",
    "window_seconds": 600,
    "tags": ["T1110", "T1078"],
    "steps": [
      {"pattern": "(Failed password|authentication failure)", "min_count": 5},
      {"pattern": "Accepted (password|publickey)"}
    ]
  }
}
```

Each step uses either a `rule_id` for an existing line rule, or an inline `pattern` compiled by CLPD's Thompson regex-to-DFA compiler. `min_count` defaults to one. State is tracked per (rule, group key), bounded by the detector's configurable `max_ips` setting; least recently used keys are evicted at capacity. Expired state is removed as events advance. A key alerts once per sequence window. For privacy and cost, the current engine accepts regex patterns that compile into the project's supported automata subset; Python `re` is not used to match rules.

Built-in examples live as separate files in `backend/rules/sequences/`. Alerts expose `trace` entries with step/state and source line context; existing automaton alerts retain their state sequence.
