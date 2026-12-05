# CRUPA

**CRUPA** is a linear-time, explainable log detection and defensive triage toolkit. Rules compile to hand-built DFA/NFA/Thompson automata instead of backtracking regex matching, which helps keep the detection path predictable and ReDoS resistant. Detection results are leads for analyst review, not proof of compromise.

[![CI](https://github.com/charangowdamd-cmd/Crupa/actions/workflows/ci.yml/badge.svg)](https://github.com/charangowdamd-cmd/Crupa/actions/workflows/ci.yml) [![Python 3.10–3.12](https://img.shields.io/badge/python-3.10--3.12-blue)](https://www.python.org/) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

## Quickstart

```bash
python -m pip install .
clpd rules list
clpd scan sample_logs/suspicious.log --format auto
```

See [Installation](docs/installation.md) for virtual environments, editable installs, the frontend and Docker Compose. Use `clpd --help` for all options.

## Quick start (Windows)

1. Install Python 3 and Node.js LTS if they are not already installed.
2. Double-click `start.bat` in the project folder (or run `start.bat` from Command Prompt).
3. Wait for the two server windows to start, then open the dashboard in your browser.

The launcher creates `.venv` when needed, installs backend and frontend dependencies, starts the API and Vite in separate windows, and opens the dashboard. It does not require `pip install -e .` or Docker. Keep both server windows open while using CRUPA.

- Dashboard: [http://localhost:5173](http://localhost:5173)
- API docs: [http://localhost:8000/docs](http://localhost:8000/docs)

## Features

- Stateful sequence rules with per-IP, per-user or custom-key windows, bounded memory and matched-event traces.
- 29 built-in SSH, web and system rules with MITRE ATT&CK tags, references, false-positive notes and positive/negative sample logs.
- Batch scanning and live file/stdin tailing with access, auth, syslog, JSONL and legacy parser plugins.
- Alert delivery to console, rotating JSONL files, generic webhooks, Slack, Discord and Telegram; credentials are read from environment variables.
- Allowlist suppression for IPs, CIDRs, users and paths; optional local MaxMind GeoIP; alert traces and MITRE tags in the dashboard.
- Human-review blocklist exports as plain IPs, nginx directives, iptables/nftables command text or fail2ban filter text. **Generated firewall commands are never executed.**
- SQLite history, FastAPI endpoints, React dashboard and an interactive automata lab.

## CLI examples

```bash
clpd scan access.log --format auto --json
clpd tail /var/log/auth.log --format auth --store
docker logs -f web | clpd tail - --format json
clpd rules lint
clpd export-blocklist --min-severity High --format nginx
clpd export-blocklist --rules R5,WEB-XSS-01 --since 2026-01-01T00:00:00Z --format iptables
clpd serve
```

See the full [CLI reference](docs/cli.md). Use `clpd.yaml` for allowlists and sink settings; keep webhook and bot tokens in environment variables. Firewall output is text for review only.

## Demo

<!-- Add an animated dashboard walkthrough at docs/media/crupa-demo.gif. -->

![CRUPA dashboard demo placeholder](docs/media/crupa-demo-placeholder.svg)

## Development

```bash
python -m pip install -e ".[dev]"
ruff check backend/app tests
python -m pytest -q
cd frontend && npm ci && npm run build
```

Contributor docs: [Architecture](docs/architecture.md), [rule authoring](docs/adding-rules.md), [sequence rules](docs/sequence-rules.md), [parser plugins](docs/parser-plugins.md), [automata design](docs/automata_design.md), and [evaluation](docs/evaluation.md). Build the docs locally with `mkdocs serve` after installing `mkdocs-material`.

Start the full stack with `docker compose up --build`; the dashboard will be at `http://localhost:8080`. SQLite is stored in a named volume and local logs are mounted read-only at `/logs`.

## Roadmap

- [ ] **Good first issue:** add a parser fixture for a new common appliance format.
- [ ] **Good first issue:** contribute one focused detection rule with benign counterexamples.
- [ ] Add streaming JSON export for very large blocklists.
- [ ] Add deployment guidance for authenticated multi-user API gateways.

## Project history

CRUPA was previously called CLPD (Cybersecurity Log Pattern Detector). The Python package and CLI remain named `clpd` for compatibility.

## License

Apache-2.0. See [LICENSE](LICENSE).
