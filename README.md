<div align="center">

# CRUPA — Cybersecurity Log Pattern Detector

**Explainable, linear-time attack detection for server logs, built on automata theory.**

[![CI](https://github.com/charangowdamd-cmd/Crupa/actions/workflows/ci.yml/badge.svg)](https://github.com/charangowdamd-cmd/Crupa/actions)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)
![Status](https://img.shields.io/badge/status-early%20release-orange.svg)

[Quick start](#quick-start) · [Features](#features) · [How it works](#how-it-works) · [Writing rules](#writing-rules) · [Contributing](#contributing) · [Roadmap](#roadmap)

<img src="docs/screenshots/overview.png" alt="CRUPA dashboard" width="800">

</div>

---

## Why CRUPA?

Most log tools are either a pile of `grep` and regex scripts, or a heavy SIEM. CRUPA sits in the middle:

- **Linear-time matching.** Patterns compile to automata (regex → NFA → DFA), so matching never backtracks. A crafted log line cannot trigger catastrophic regex backtracking (ReDoS).
- **Explainable alerts.** Every alert carries a *trace*: the exact states or steps that led to it. You can see why it fired.
- **Multi-step detection.** Attacks like "many failed SSH logins, then a success" are modeled as per-key state machines with counters and time windows, not just single-line matches.
- **Practical.** Reads real log formats, follows live files, sends alerts to chat and webhooks, and exports blocklists.
- **Easy to extend.** Rules are plain files with sample logs, and parsers are plugins.

> CRUPA began as a Theory of Computation project and is being developed into a practical open source tool.

## Features

| Area | What you get |
|---|---|
| **Detection** | Single-line pattern rules and stateful sequence rules (ordered steps, match counts, grouping key, time window) |
| **Rule library** | 29 built-in rules across SSH, web and system categories, tagged with MITRE ATT&CK techniques, each with positive and negative sample logs |
| **Parsers** | nginx/Apache access logs, Linux `auth.log`, syslog, JSON lines, `--format auto` detection, and a plugin interface via the `clpd.parsers` entry point |
| **Live mode** | `clpd tail` follows files (handles rotation and truncation) or reads from stdin |
| **Alerting** | Console, webhook, Slack, Discord, Telegram and rotating JSONL file sinks, with deduplication and per-rule rate limiting |
| **Response** | Allowlists, and blocklist export (plain list, nginx `deny`, iptables/nftables commands, fail2ban filter). Export only generates output, it never changes your firewall |
| **Enrichment** | Optional local GeoIP lookup and MITRE ATT&CK tags |
| **Dashboard** | React UI with scan history, severity summaries, rule management (import/export, testing against sample logs, change history) and alert traces |
| **API safety** | Optional bearer-token auth, request-size limits and per-client rate limiting |
| **Tooling** | Rule linter, benchmarks, synthetic attack-log generator, Docker, GitHub Actions CI |

## Quick start

### Requirements

- Python 3.10+
- Node.js 18+ (only for the dashboard)

### 1. Clone and install

```bash
git clone https://github.com/charangowdamd-cmd/Crupa.git
cd Crupa

python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1      Linux/macOS: source .venv/bin/activate

pip install -e .
```

If you prefer not to install the package, run commands from the `backend/` folder with `python -m app.cli` instead of `clpd`.

### 2. Scan a log

```bash
clpd scan sample_logs/suspicious.log --format auto
clpd scan sample_logs/mixed.log --format auto --json
```

### 3. Watch a live log

```bash
clpd tail /var/log/nginx/access.log --format access

# or pipe from anything
docker logs -f my-app | clpd tail - --format auto
```

### 4. Run the dashboard and API

```bash
# Terminal 1: API
clpd serve

# Terminal 2: dashboard
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (usually `http://localhost:5173`). Interactive API docs are at `http://127.0.0.1:8000/docs`.

### Docker

```bash
docker compose up --build
```

The database is stored in a named volume. See [docs/security-and-storage.md](docs/security-and-storage.md) before exposing it to a network.

## Command reference

```text
clpd scan <file> --format <name|auto> [--rules DIR] [--json] [--store]
clpd tail <file|-> --format <name|auto> [--rules DIR] [--store]
clpd rules list
clpd rules validate <path>
clpd rules lint
clpd export-blocklist --format <list|nginx|iptables|nftables|fail2ban> [--min-severity LEVEL]
clpd serve
```

Run `clpd <command> --help` for all options. Settings can also be placed in a `clpd.yaml` config file (sinks, allowlists, limits). Secrets such as webhook URLs and API tokens belong in environment variables, never in the repository.

## How it works

```
 Log source ──► Parser ──► Normalized event ──► Automata engine ──► Sequence engine ──► Alerts
 (file/tail/     (nginx,     (time, ip, user,    (regex → NFA → DFA,   (per-key state,       │
  stdin)          auth,       path, status,       linear-time match)    counters, window)    ├─► Dashboard / API
                  syslog,     message)                                                       ├─► Sinks (Slack, webhook…)
                  JSON)                                                                      └─► Blocklist export
```

1. **Parse.** Each line becomes a normalized event. Malformed lines are skipped and counted, never fatal.
2. **Match.** Rule patterns are compiled to automata and run against the relevant fields in time proportional to the input length.
3. **Sequence.** For stateful rules, each key (for example a source IP) has its own state, advanced by matching events and expired by the time window. Memory is bounded by a key cap and eviction of expired keys.
4. **Explain.** An alert includes the trace of states or steps that produced it.

Counters and time windows go beyond what a pure finite automaton can do, so they are handled by the sequence engine layered on top of the automata core. Details are in [docs/automata_design.md](docs/automata_design.md).

## Writing rules

Rules are JSON files. See [docs/sequence-rules.md](docs/sequence-rules.md) and the built-in rules in `backend/rules/` for the exact schema.

```json
{
  "id": "SEQ-SSH-COMPROMISE",
  "name": "SSH brute force then successful login",
  "type": "sequence",
  "scope": "sequence",
  "severity": "Critical",
  "enabled": true,
  "definition": {
    "group_by": "src_ip",
    "window_seconds": 600,
    "steps": [
      { "pattern": "(Failed password|authentication failure|invalid user)", "min_count": 5 },
      { "pattern": "Accepted (password|publickey)|session opened for user" }
    ]
  },
  "tags": ["T1110", "T1078"],
  "references": ["https://attack.mitre.org/"],
  "false_positive_note": "Review surrounding activity and validate the source before escalation."
}
```

Every rule should ship with sample logs:

```
tests/data/<RULE-ID>.positive.log   # lines that must trigger the rule
tests/data/<RULE-ID>.negative.log   # lines that must not trigger the rule
```

CI automatically loads every rule and checks both files, so a contribution is one rule file plus two small log files. Validate locally with `clpd rules lint`.

## Sample data

The `sample_logs/` folder contains synthetic normal, suspicious, and mixed logs plus labeled and evasion datasets. All sample IP addresses use reserved documentation ranges; no real user logs are included.

## Performance and evaluation

- **ReDoS comparison** between Python `re` and CRUPA's automata engine: see [docs/evaluation.md](docs/evaluation.md).
- **Throughput and memory** benchmarks: see [docs/benchmark_results.md](docs/benchmark_results.md).
- **Detection quality** (precision, recall, false positives per rule) on a synthetic labeled set: see [docs/evaluation.md](docs/evaluation.md).

Results depend on your machine, and the evaluation data is synthetic. Treat the numbers as indicative, and please open an issue if you can reproduce them on real logs.

## Security

- Authentication is optional. Set a token through the environment variable described in [docs/security-and-storage.md](docs/security-and-storage.md) before exposing the API anywhere.
- Rate limiting is per process. Use a gateway if you run multiple workers.
- Do not upload real or sensitive logs to a public demo.
- Blocklist export prints rules for you to review. CRUPA never runs firewall commands itself.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Project layout

```
backend/      Python package: automata core, parsers, rules engine, CLI, FastAPI app
backend/rules/ Built-in rules, grouped by ssh / web / system
tests/        Test suite and per-rule sample logs
docs/         MkDocs documentation, design notes, evaluation
sample_logs/  Synthetic logs for trying the tool
```

## Contributing

Contributions are welcome, and the easiest way to start is a new rule.

1. Read [CONTRIBUTING.md](CONTRIBUTING.md).
2. Fork the repo and create a branch.
3. Add your rule plus positive and negative sample logs.
4. Run `python -m pytest -q`, `ruff check backend/app tests` and `clpd rules lint`.
5. Open a pull request.

Look for issues labeled **good first issue**. Parsers, rules, documentation and test data are all useful.

## Roadmap

- [ ] Faster detection pipeline (literal prefilter, lazy DFA caching, batched writes) `good first issue` for benchmarking help
- [ ] Evaluation on public labeled log datasets
- [ ] More parsers (Windows Event logs, journald, Apache error logs, cloud audit logs)
- [ ] URL-decoding and case-normalization stage for evasion-resistant matching
- [ ] Sigma rule import
- [ ] Published package on PyPI and a container image
- [ ] Multi-worker safe rate limiting and an optional Postgres backend
- [ ] Demo GIF and hosted sandbox with synthetic data

## Limitations

- Rule-based, so it detects the patterns you give it, not unknown attack types.
- The full pipeline is slower than the parsers alone and has not yet been optimized for very high-volume streams.
- Evaluated mostly on synthetic data so far.

## License

Released under the [Apache License 2.0](LICENSE).

## Author

Developed by **Charan Gowda M D**, Computer Science and Engineering, Sai Vidya Institute of Technology (VTU).

If CRUPA is useful to you, a star on the repository helps others find it.
