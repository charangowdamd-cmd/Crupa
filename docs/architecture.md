# Architecture

```mermaid
flowchart LR
  Logs[Log files / stdin] --> Parser[Parser registry]
  Parser --> Event[Normalized LogEvent]
  Event --> Core[Tokenizer + DFA/NFA/Thompson DFA]
  Core --> Stateful[Bounded per-key sequence states]
  Core --> Allowlist[Allowlist + optional GeoIP]
  Stateful --> Allowlist
  Allowlist --> Sinks[Console / files / webhooks]
  Allowlist --> SQLite[(SQLite scans, alerts, traces)]
  SQLite --> API[FastAPI]
  API --> UI[React CRUPA dashboard]
```

Batch API uploads, CLI scans, and tail mode share the `PerIPDetector` event-processing pipeline. Parsers normalize provider-specific lines into common event fields. Line rules use compiled deterministic automata. Temporal rules hold bounded progress per `(rule, group key)` and carry matched-event traces. SQLite is local single-user storage by default; deployment operators should put it on a persistent volume and protect the API appropriately.
