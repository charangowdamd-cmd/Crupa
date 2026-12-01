# Cybersecurity Log Pattern Detector (CLPD)

Automata-based log analysis and suspicious-activity detection built for Theory of Computation (TOC). Uses self-written **DFA**, **NFA** (with $\varepsilon$-transitions and subset construction), **Hopcroft DFA minimisation**, and a **Thompson regex-to-DFA compiler** (no Python `re` used in detection).

## Quickstart (< 5 commands)

```bash
pip install -r backend/requirements.txt
python -m pytest -v tests/
cd backend && uvicorn app.main:app --reload
```

API docs are then available at `http://127.0.0.1:8000/docs`.

## Architecture

- `backend/app/automata/` — Self-contained `DFA`, `NFA`, `minimize_dfa`, `RegexCompiler`, and R1–R4 constructors (`build_r1_dfa`, `build_r2_dfa`, `build_r3_nfa`, `build_r4_dfa`).
- `backend/app/parser/` — Streaming parser for 3 log formats (simple, time-only, Apache/Nginx access) + `Tokenizer` over $\Sigma = \{S, F, D, I, T, N\}$ (`I > T > D > F > S > N`).
- `backend/app/detection/` — JSON rule loader (`backend/rules/default_rules.json`), per-IP runner with LRU eviction (`max_ips=100_000`), and alert-once semantics.
- `backend/app/db/` — Parameterised `sqlite3` persistence (`scans`, `events`, `alerts`, `rules`).
- `backend/app/api/` — FastAPI routes (`/api/scans`, `/api/rules`, `/api/simulate`, `/api/benchmarks`) with 10 MB upload limit, `.log`/`.txt` validation, CSV/PDF export, and restricted CORS (`localhost:5173`).
- `sample_logs/` — `normal.log`, `suspicious.log`, `mixed.log`, and `labelled_dataset.json` (5,254 lines, 66 ground-truth alerts + hard negatives).

## Scope & Theoretical Limits

- **Regular languages only:** DFA/NFA recognise regular languages. Counting patterns like $\{F^n S^n\}$ or time-window rules are outside pure finite automata.
- **Deployment scope:** Local, single-user tool with no authentication; matches are security *indicators*, not proof of attack.
