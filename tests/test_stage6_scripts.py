"""Tests for Stage 6 benchmark and evaluation scripts."""

from app.scripts.benchmark import run_benchmarks
from app.scripts.evaluate import run_evaluation


def test_benchmark_reduced_input_schema_and_identical_counts():
    data = run_benchmarks(n_lines=500, repeats=1)
    assert data["available"] is True
    assert data["n_lines"] == 500
    assert len(data["results"]) == 9  # 3 rules (R3, R5, R6) x 3 machines

    # Identical alert/match counts across NFA, Subset DFA, Minimised DFA per rule
    for rule_id in ("R3", "R5", "R6"):
        rows = [r for r in data["results"] if r["rule_id"] == rule_id]
        assert len(rows) == 3
        counts = {r["alerts"] for r in rows}
        assert len(counts) == 1, f"{rule_id} counts differed: {rows}"

    assert len(data["blowup"]) == 9  # n = 2..10
    for row in data["blowup"]:
        assert row["nfa_states"] == row["n"] + 1
        assert row["subset_dfa_states"] == 2 ** row["n"]


def test_evaluate_reproduces_labelled_dataset_totals():
    report = run_evaluation()
    assert report["total_lines"] >= 5000
    assert report["expected_count"] >= 60
    assert report["overall"]["tp"] == report["expected_count"]
    assert report["overall"]["fp"] == 0
    assert report["overall"]["fn"] == 0
    assert report["overall"]["precision"] == 1.0
    assert report["overall"]["recall"] == 1.0
    assert report["overall"]["f1"] == 1.0
