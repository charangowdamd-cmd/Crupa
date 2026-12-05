# Contributing to CRUPA

Thanks for helping improve CRUPA. Please keep changes focused and explain the defensive use case.

## Development setup

```bash
python -m pip install -e ".[dev]"
cd frontend && npm ci
```

Before opening a pull request, run `ruff check backend/app tests`, `python -m pytest -q`, and `cd frontend && npm run build` when frontend files change.

## Rules

Rules must have a stable unique ID, name, description, severity, MITRE ATT&CK tags where applicable, references, and a false-positive note. Add `tests/data/<RULE-ID>.positive.log` and `.negative.log`; `clpd rules lint` checks the metadata and fixtures. Keep core matching on the automata engine. See [rule authoring](docs/adding-rules.md).

## Parser plugins

Implement the documented `LogParser` protocol, return `None` for malformed input, and add valid/malformed parser tests. Avoid retaining unbounded raw log data.

## Pull requests

Describe the problem, approach, validation, behavior changes and any privacy implications. Never commit credentials, customer logs, or private GeoIP databases. Generated firewall output is for operator review and must not be executed by the application.
