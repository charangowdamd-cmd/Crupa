# How to add a detection rule

1. Choose a stable ID and descriptive name. Keep detections focused and document what evidence they represent.
2. For one-line indicators, add a `regex` / `line` rule. Patterns are compiled to the project's DFA; unsupported regex syntax is rejected during validation.
3. For temporal behavior, add a `sequence` / `sequence` rule with ordered `steps`, a useful `group_by` field, and a bounded `window_seconds`. Prefer referencing a reusable line rule with `rule_id`; use an inline `pattern` for a rule-specific matcher. Add severity and relevant MITRE ATT&CK technique IDs in `definition.tags`.
4. Put one JSON rule per file in `backend/rules/sequences/` for stateful built-ins, or add line rules to `backend/rules/default_rules.json`. Validate with `clpd rules validate backend/rules`.
5. Add positive and negative examples under `tests/data/` and cover expected behavior in tests. Detections are indicators for analyst review, not proof of an intrusion.

All core matching runs through deterministic automata and is linear in input length for each compiled matcher.
