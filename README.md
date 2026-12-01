# Cybersecurity Log Pattern Detector (CLPD)

Automata-based log analysis and suspicious-activity detection built for Theory of Computation (TOC). Every rule is powered by self-written **DFA**, **NFA** (with $\varepsilon$-transitions and subset construction), **Hopcroft DFA minimisation**, and a **Thompson regex-to-DFA compiler** (Python `re` is never used for detection, only as a test oracle).

## Architecture

```mermaid
flowchart LR
    U["Upload / Paste (.log, .txt)"] --> P["Streaming Parser (3 formats)"]
    P --> T["Tokenizer (Sigma = {S,F,D,I,T,N}, I>T>D>F>S>N)"]
    T --> D["PerIPDetector (DFA / NFA / Compiled Regex DFA)"]
    D --> A["Alert Engine (alert-once on state entry)"]
    A --> DB["SQLite (scans, events, alerts, rules)"]
    DB --> UI["React + React Flow Automata Lab & Dashboard"]
```

## TOC Concepts to Code

| TOC Concept | Implementation | Tests |
| --- | --- | --- |
| **DFA (5-tuple, total $\delta$)** | [dfa.py](backend/app/automata/dfa.py), [rules.py](backend/app/automata/rules.py) | [test_dfa.py](tests/test_dfa.py) |
| **NFA ($\varepsilon$-closure, state-set trace)** | [nfa.py](backend/app/automata/nfa.py) | [test_nfa.py](tests/test_nfa.py) |
| **Subset construction ($\text{NFA} \to \text{DFA}$)** | `NFA.to_dfa()` in [nfa.py](backend/app/automata/nfa.py) | [test_nfa.py](tests/test_nfa.py), [test_minimize.py](tests/test_minimize.py) |
| **DFA minimisation (Hopcroft)** | [minimize.py](backend/app/automata/minimize.py) | [test_minimize.py](tests/test_minimize.py) |
| **Thompson construction & regex compiler** | [regex_compiler.py](backend/app/automata/regex_compiler.py) | [test_regex_compiler.py](tests/test_regex_compiler.py) |
| **Pumping Lemma & regular limits** | [automata_design.md](docs/automata_design.md), [limitations.md](docs/limitations.md) | [evasion_dataset.json](sample_logs/evasion_dataset.json) |

## Setup & Running

### Backend
```bash
pip install -r backend/requirements.txt
cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 (set VITE_API_URL to override http://localhost:8000)
npm run build      # production bundle in frontend/dist/
```

## Running Tests, Benchmarks & Playwright E2E

```bash
# Backend unit, differential, dataset & API tests (41 tests)
python -m pytest -v tests/

# Benchmarks (100k lines, NFA vs Subset DFA vs Minimised DFA) & Evaluation
python backend/app/scripts/benchmark.py
python backend/app/scripts/evaluate.py

# Playwright E2E (with backend on :8000 and frontend on :5173)
cd frontend && npx playwright install chromium && node e2e/automata-lab.spec.js
```

## 5-Minute Demo Walkthrough

1. Open **Log Analyzer** (`/analyze`), upload `sample_logs/suspicious.log`, and watch the **Stepper** advance (`Upload → Parse → Tokenise → Detect → Results`).
2. Click **Open Detection Results** (`/results`), inspect the severity badges, filter or export CSV/PDF, and click the **R1 — Brute Force Login** alert for `192.168.1.10`.
3. Click **Open in Automata Lab** (`/lab`). Use **Step**, **Play**, and **Reset** to watch R1's DFA move from `q0 → q1 → q2 → q3` while the token tape and offending log lines highlight in sync.
4. Switch Rule to **R3** (NFA) and select **Try Your Own Input** with `FNND` to see multi-state highlighting (`{q0, q1}` → `{q0, q2}`).
5. Try an invalid symbol such as `FX` on R1 to see the `422` validation error, and open **History & Comparison** (`/history`) to view the NFA vs DFA benchmark table.

## Screenshots

- **Overview (Magic Bento + Line Waves):** `docs/screenshots/overview.png`
- **Log Analyzer (Stepper):** `docs/screenshots/log-analyzer-stepper.png`
- **Detection Results:** `docs/screenshots/detection-results.png`
- **Automata Lab (R1 DFA mid-run):** `docs/screenshots/automata-lab-r1.png`
- **Automata Lab (R3 NFA state-set):** `docs/screenshots/automata-lab-r3.png`

## Reports & Evaluation

- [Automata Design & Theory Report](docs/automata_design.md)
- [Benchmark Results (100k lines + state blow-up)](docs/benchmark_results.md)
- [Evaluation Results (5,254 lines, F1 = 1.0000)](docs/evaluation_results.md)
- [Limitations & Evasion Analysis](docs/limitations.md)

## Scope & Credits

- **Scope:** Local, single-user educational/triage tool with no authentication; matches are security *indicators*, not proof of attack.
- **UI Credits:** Animated Stepper, Line Waves (OGL), and Magic Bento (GSAP) components adapted from [React Bits](https://reactbits.dev/) (MIT-style open-source UI library) and tuned to the dark security-dashboard theme with `prefers-reduced-motion` support.
