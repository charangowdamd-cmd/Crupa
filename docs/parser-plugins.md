# Parser plugins

Parsers implement the `LogParser` protocol in `backend/app/parser/plugins.py`:

```python
from app.parser import LogEvent

class ExampleParser:
    name = "example"

    def parse(self, line: str, line_no: int = 1) -> LogEvent | None:
        # Return None for malformed/unrecognized input.
        return LogEvent(line_no, "", "unknown", line.strip(), line)
```

Normalize event data into `timestamp`, `source_ip` (the `src_ip` concept), `user`, `method`, `path`, `status_code` (the `status` concept), `message`, and `raw`. Register an instance with `ParserRegistry.register()`, or publish a factory using the Python entry point group `clpd.parsers`. Entry-point factories are discovered automatically. Built-ins are `legacy`, `access`, `auth`, `syslog`, and `json`; JSONL supports dotted-field mappings through `JSONLinesParser(mapping={...})`. `--format auto` samples initial lines to select the parser. Unmatched lines are skipped and counted rather than terminating a scan.
