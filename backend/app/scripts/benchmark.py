"""Benchmark NFA vs subset-constructed DFA vs minimised DFA (R3, R5, R6) and state blow-up."""

from __future__ import annotations

import json
import random
import statistics
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable

BACKEND_DIR = Path(__file__).resolve().parents[2]
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.automata import (  # noqa: E402
    DFA,
    EPSILON,
    NFA,
    OTHER,
    RegexCompiler,
    build_r3_nfa,
    entered_accepting_steps,
    minimize_dfa,
)
from app.parser import Tokenizer, parse_file  # noqa: E402
from app.parser.tokenizer import R5_PATTERN, R6_PATTERN  # noqa: E402


def _count_nfa_transitions(nfa: NFA) -> tuple[int, int]:
    total = 0
    eps = 0
    for row in nfa.transitions.values():
        for sym, targets in row.items():
            cnt = len(targets)
            total += cnt
            if sym == EPSILON:
                eps += cnt
    return total, eps


def _count_dfa_transitions(dfa: DFA) -> int:
    return sum(len(row) for row in dfa.transitions.values())


def _nfa_search_line(
    nfa: NFA,
    text: str,
    eps_cache: dict[str, frozenset[str]],
) -> bool:
    current = eps_cache[nfa.start_state]
    if current & nfa.accepting_states:
        return True
    alphabet = nfa.alphabet
    transitions = nfa.transitions
    accepting = nfa.accepting_states
    for ch in text:
        sym = ch if ch in alphabet else OTHER
        nxt: set[str] = set()
        for st in current:
            for dst in transitions.get(st, {}).get(sym, ()):
                nxt.update(eps_cache[dst])
        current = frozenset(nxt)
        if current & accepting:
            return True
    return False


def _measure_median_ms(fn: Callable[[], Any], repeats: int) -> tuple[float, Any]:
    times: list[float] = []
    last_res = None
    for _ in range(repeats):
        t0 = time.perf_counter()
        last_res = fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return round(statistics.median(times), 3), last_res


def _measure_peak_kb(fn: Callable[[], Any]) -> float:
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return round(peak / 1024.0, 2)


def _generate_inputs(n_lines: int, seed: int = 42) -> tuple[list[str], list[str]]:
    susp_res = parse_file(ROOT_DIR / "sample_logs" / "suspicious.log")
    norm_res = parse_file(ROOT_DIR / "sample_logs" / "normal.log")
    tokenizer = Tokenizer()
    rng = random.Random(seed)

    base_events = susp_res.events + norm_res.events
    pairs = [(tokenizer.tokenize(ev), ev.raw) for ev in base_events]
    sampled = [rng.choice(pairs) for _ in range(n_lines)]
    token_stream = [sym for sym, _ in sampled]
    raw_lines = [raw for _, raw in sampled]
    return token_stream, raw_lines


def _build_nth_from_end_nfa(n: int) -> NFA:
    """NFA for 'the n-th symbol from the end is a' over {a, b} (n+1 states)."""
    states = frozenset(f"q{i}" for i in range(n + 1))
    transitions: dict[str, dict[str, frozenset[str]]] = {
        "q0": {"a": frozenset({"q0", "q1"}), "b": frozenset({"q0"})}
    }
    for i in range(1, n):
        transitions[f"q{i}"] = {
            "a": frozenset({f"q{i + 1}"}),
            "b": frozenset({f"q{i + 1}"}),
        }
    return NFA(
        states=states,
        alphabet=frozenset({"a", "b"}),
        transitions=transitions,
        start_state="q0",
        accepting_states=frozenset({f"q{n}"}),
    )


def run_benchmarks(n_lines: int = 100_000, repeats: int = 3) -> dict[str, Any]:
    """Run NFA vs subset DFA vs minimised DFA benchmarks and state blow-up demo."""
    token_stream, raw_lines = _generate_inputs(n_lines)
    compiler = RegexCompiler()
    results: list[dict[str, Any]] = []

    # 1. R3 sequence rule over token stream
    r3_build_nfa_ms, r3_nfa = _measure_median_ms(build_r3_nfa, repeats)
    r3_build_dfa_ms, r3_dfa = _measure_median_ms(lambda: r3_nfa.to_dfa(), repeats)
    r3_build_min_ms, r3_min = _measure_median_ms(lambda: minimize_dfa(r3_dfa), repeats)

    r3_scan_nfa_ms, r3_nfa_alerts = _measure_median_ms(
        lambda: len(entered_accepting_steps(r3_nfa.run(token_stream).trace, r3_nfa.accepting_states)),
        repeats,
    )
    r3_scan_dfa_ms, r3_dfa_alerts = _measure_median_ms(
        lambda: len(entered_accepting_steps(r3_dfa.run(token_stream).trace, r3_dfa.accepting_states)),
        repeats,
    )
    r3_scan_min_ms, r3_min_alerts = _measure_median_ms(
        lambda: len(entered_accepting_steps(r3_min.run(token_stream).trace, r3_min.accepting_states)),
        repeats,
    )
    assert r3_nfa_alerts == r3_dfa_alerts == r3_min_alerts, (
        f"R3 alert mismatch: nfa={r3_nfa_alerts}, dfa={r3_dfa_alerts}, min={r3_min_alerts}"
    )

    nfa_trans, nfa_eps = _count_nfa_transitions(r3_nfa)
    results.extend([
        {
            "rule_id": "R3",
            "machine": "NFA",
            "states": len(r3_nfa.states),
            "transitions": nfa_trans,
            "epsilon_transitions": nfa_eps,
            "build_ms": r3_build_nfa_ms,
            "scan_ms": r3_scan_nfa_ms,
            "peak_memory_kb": _measure_peak_kb(lambda: r3_nfa.run(token_stream)),
            "alerts": r3_nfa_alerts,
        },
        {
            "rule_id": "R3",
            "machine": "Subset DFA",
            "states": len(r3_dfa.states),
            "transitions": _count_dfa_transitions(r3_dfa),
            "epsilon_transitions": 0,
            "build_ms": r3_build_dfa_ms,
            "scan_ms": r3_scan_dfa_ms,
            "peak_memory_kb": _measure_peak_kb(lambda: r3_dfa.run(token_stream)),
            "alerts": r3_dfa_alerts,
        },
        {
            "rule_id": "R3",
            "machine": "Minimised DFA",
            "states": len(r3_min.states),
            "transitions": _count_dfa_transitions(r3_min),
            "epsilon_transitions": 0,
            "build_ms": r3_build_min_ms,
            "scan_ms": r3_scan_min_ms,
            "peak_memory_kb": _measure_peak_kb(lambda: r3_min.run(token_stream)),
            "alerts": r3_min_alerts,
        },
    ])

    # 2. R5 & R6 regex rules over raw log lines
    for rule_id, pattern in (("R5", R5_PATTERN), ("R6", R6_PATTERN)):
        b_nfa_ms, nfa = _measure_median_ms(
            lambda p=pattern: compiler.compile_to_nfa(p, ignore_case=True, search_mode=True),
            repeats,
        )
        b_dfa_ms, dfa = _measure_median_ms(lambda m=nfa: m.to_dfa(), repeats)
        b_min_ms, min_dfa = _measure_median_ms(lambda d=dfa: minimize_dfa(d), repeats)

        eps_cache = {st: nfa.epsilon_closure({st}) for st in nfa.states}
        s_nfa_ms, nfa_matches = _measure_median_ms(
            lambda m=nfa, ec=eps_cache: sum(1 for line in raw_lines if _nfa_search_line(m, line, ec)),
            repeats,
        )
        s_dfa_ms, dfa_matches = _measure_median_ms(
            lambda d=dfa: sum(1 for line in raw_lines if compiler.search(d, line)),
            repeats,
        )
        s_min_ms, min_matches = _measure_median_ms(
            lambda d=min_dfa: sum(1 for line in raw_lines if compiler.search(d, line)),
            repeats,
        )
        assert nfa_matches == dfa_matches == min_matches, (
            f"{rule_id} match mismatch: nfa={nfa_matches}, dfa={dfa_matches}, min={min_matches}"
        )

        n_tr, n_ep = _count_nfa_transitions(nfa)
        results.extend([
            {
                "rule_id": rule_id,
                "machine": "NFA",
                "states": len(nfa.states),
                "transitions": n_tr,
                "epsilon_transitions": n_ep,
                "build_ms": b_nfa_ms,
                "scan_ms": s_nfa_ms,
                "peak_memory_kb": _measure_peak_kb(lambda m=nfa, ec=eps_cache: sum(1 for line in raw_lines[:2000] if _nfa_search_line(m, line, ec))),
                "alerts": nfa_matches,
            },
            {
                "rule_id": rule_id,
                "machine": "Subset DFA",
                "states": len(dfa.states),
                "transitions": _count_dfa_transitions(dfa),
                "epsilon_transitions": 0,
                "build_ms": b_dfa_ms,
                "scan_ms": s_dfa_ms,
                "peak_memory_kb": _measure_peak_kb(lambda d=dfa: sum(1 for line in raw_lines[:2000] if compiler.search(d, line))),
                "alerts": dfa_matches,
            },
            {
                "rule_id": rule_id,
                "machine": "Minimised DFA",
                "states": len(min_dfa.states),
                "transitions": _count_dfa_transitions(min_dfa),
                "epsilon_transitions": 0,
                "build_ms": b_min_ms,
                "scan_ms": s_min_ms,
                "peak_memory_kb": _measure_peak_kb(lambda d=min_dfa: sum(1 for line in raw_lines[:2000] if compiler.search(d, line))),
                "alerts": min_matches,
            },
        ])

    # 3. State blow-up demonstration: n-th symbol from end is 'a' (n = 2..10)
    blowup: list[dict[str, int]] = []
    for n in range(2, 11):
        nfa_b = _build_nth_from_end_nfa(n)
        dfa_b = nfa_b.to_dfa(max_states=2048)
        min_b = minimize_dfa(dfa_b)
        blowup.append({
            "n": n,
            "nfa_states": len(nfa_b.states),
            "subset_dfa_states": len(dfa_b.states),
            "minimized_dfa_states": len(min_b.states),
        })

    return {
        "available": True,
        "n_lines": n_lines,
        "repeats": repeats,
        "results": results,
        "blowup": blowup,
    }


def write_outputs(data: dict[str, Any]) -> None:
    bench_json_path = BACKEND_DIR / "benchmarks.json"
    bench_json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    md_lines = [
        "# NFA vs Subset DFA vs Minimised DFA Benchmark Results",
        "",
        f"Input size: **{data['n_lines']:,} lines** (median of {data['repeats']} runs).",
        "",
        "## Rule Comparison (R3, R5, R6)",
        "",
        "| Rule | Machine | States | Transitions | ε-Transitions | Build (ms) | Scan (ms) | Peak Mem (KB) | Alerts/Matches |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in data["results"]:
        md_lines.append(
            f"| {r['rule_id']} | {r['machine']} | {r['states']} | {r['transitions']} | "
            f"{r['epsilon_transitions']} | {r['build_ms']} | {r['scan_ms']} | "
            f"{r['peak_memory_kb']} | {r['alerts']} |"
        )

    md_lines.extend([
        "",
        "## State Blow-Up Demonstration: *n*-th Symbol from End is `a` over `{a, b}`",
        "",
        "| n | NFA States (n+1) | Subset DFA States (2^n) | Minimised DFA States |",
        "| ---: | ---: | ---: | ---: |",
    ])
    for b in data["blowup"]:
        md_lines.append(
            f"| {b['n']} | {b['nfa_states']} | {b['subset_dfa_states']} | {b['minimized_dfa_states']} |"
        )

    md_lines.extend([
        "",
        "## Method and Caveats",
        "",
        "- **Synthetic shuffled input:** The 100,000-line input is generated by sampling with replacement from `sample_logs/suspicious.log` and `sample_logs/normal.log` using a fixed random seed (`seed=42`). Earlier periodic tiling caused R3 and R6 counts to coincide artificially; shuffled sampling avoids fixed-period artifacts while keeping the benchmark reproducible.",
        "- **Peak memory slice:** `tracemalloc` peak memory for R5 and R6 is measured on a 2,000-line slice of the generated input rather than all 100,000 lines to keep memory-tracing overhead bounded.",
        "- **Minimised vs Subset DFA timing:** Small scan-time differences (a few milliseconds) between Subset DFA and Minimised DFA are within normal Python timing noise, since both execute one dictionary lookup per character.",
    ])

    docs_dir = ROOT_DIR / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "benchmark_results.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    report = run_benchmarks(n_lines=100_000, repeats=3)
    write_outputs(report)
    print(f"Benchmarks written to {BACKEND_DIR / 'benchmarks.json'} and {ROOT_DIR / 'docs' / 'benchmark_results.md'}")
