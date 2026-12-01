"""Evaluate detection precision, recall, and F1 on sample_logs/labelled_dataset.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[2]
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.detection import PerIPDetector, load_rules_from_file  # noqa: E402
from app.parser import parse_stream  # noqa: E402


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return round(precision, 4), round(recall, 4), round(f1, 4)


def run_evaluation(
    dataset_path: Path | None = None,
    rules_path: Path | None = None,
) -> dict[str, Any]:
    """Run the full detector on the labelled dataset and compute per-rule & overall metrics."""
    ds_path = dataset_path or (ROOT_DIR / "sample_logs" / "labelled_dataset.json")
    rl_path = rules_path or (BACKEND_DIR / "rules" / "default_rules.json")

    dataset = json.loads(ds_path.read_text(encoding="utf-8"))
    rules = load_rules_from_file(rl_path)
    parsed = parse_stream(dataset["lines"])
    detector = PerIPDetector(rules)

    detected_tuples: list[tuple[str, str, int]] = []
    for ev in parsed.events:
        for alert in detector.process_event(ev):
            detected_tuples.append((alert.rule_id, alert.source_ip, alert.line_numbers[-1]))

    truth_tuples: list[tuple[str, str, int]] = [
        (item["rule_id"], item["source_ip"], item["line_no"])
        for item in dataset["expected_alerts"]
    ]

    detected_set = set(detected_tuples)
    truth_set = set(truth_tuples)

    false_positives = sorted(detected_set - truth_set)
    false_negatives = sorted(truth_set - detected_set)

    rule_ids = [r.id for r in rules]
    per_rule: list[dict[str, Any]] = []
    total_tp = 0
    total_fp = 0
    total_fn = 0

    for rid in rule_ids:
        d_r = {t for t in detected_set if t[0] == rid}
        t_r = {t for t in truth_set if t[0] == rid}
        tp = len(d_r & t_r)
        fp = len(d_r - t_r)
        fn = len(t_r - d_r)
        total_tp += tp
        total_fp += fp
        total_fn += fn
        p, r, f1 = _prf(tp, fp, fn)
        per_rule.append({
            "rule_id": rid,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": p,
            "recall": r,
            "f1": f1,
        })

    ov_p, ov_r, ov_f1 = _prf(total_tp, total_fp, total_fn)
    return {
        "total_lines": dataset["total_lines"],
        "malformed_lines": parsed.malformed_count,
        "expected_count": len(truth_tuples),
        "detected_count": len(detected_tuples),
        "overall": {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": ov_p,
            "recall": ov_r,
            "f1": ov_f1,
        },
        "per_rule": per_rule,
        "false_positives": [{"rule_id": a, "source_ip": b, "line_no": c} for a, b, c in false_positives],
        "false_negatives": [{"rule_id": a, "source_ip": b, "line_no": c} for a, b, c in false_negatives],
    }


def write_outputs(data: dict[str, Any]) -> None:
    docs_dir = ROOT_DIR / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "evaluation_results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    ov = data["overall"]
    lines = [
        "# Detection Evaluation Results",
        "",
        f"Dataset: `sample_logs/labelled_dataset.json` (**{data['total_lines']:,} lines**, "
        f"**{data['expected_count']} ground-truth alerts**, **{data['detected_count']} detected**).",
        "",
        "## Per-Rule & Overall Metrics",
        "",
        "| Rule | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in data["per_rule"]:
        lines.append(
            f"| {r['rule_id']} | {r['tp']} | {r['fp']} | {r['fn']} | "
            f"{r['precision']:.4f} | {r['recall']:.4f} | {r['f1']:.4f} |"
        )
    lines.append(
        f"| **Overall** | **{ov['tp']}** | **{ov['fp']}** | **{ov['fn']}** | "
        f"**{ov['precision']:.4f}** | **{ov['recall']:.4f}** | **{ov['f1']:.4f}** |"
    )

    lines.extend(["", "## False Positives", ""])
    if data["false_positives"]:
        for fp in data["false_positives"]:
            lines.append(f"- `{fp['rule_id']}` IP `{fp['source_ip']}` line `{fp['line_no']}`")
    else:
        lines.append("None (0 false positives).")

    lines.extend(["", "## False Negatives", ""])
    if data["false_negatives"]:
        for fn in data["false_negatives"]:
            lines.append(f"- `{fn['rule_id']}` IP `{fn['source_ip']}` line `{fn['line_no']}`")
    else:
        lines.append("None (0 false negatives).")

    (docs_dir / "evaluation_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_evasion_check(
    evasion_path: Path | None = None,
    rules_path: Path | None = None,
) -> dict[str, Any]:
    """Run the detector on the held-out evasion dataset and summarise caught vs missed."""
    ev_path = evasion_path or (ROOT_DIR / "sample_logs" / "evasion_dataset.json")
    rl_path = rules_path or (BACKEND_DIR / "rules" / "default_rules.json")

    data = json.loads(ev_path.read_text(encoding="utf-8"))
    rules = load_rules_from_file(rl_path)
    raw_lines = [item["raw"] for item in data["lines"]]
    parsed = parse_stream(raw_lines)
    detector = PerIPDetector(rules)

    alerts_by_line: dict[int, list[str]] = {}
    for ev in parsed.events:
        for alert in detector.process_event(ev):
            alerts_by_line.setdefault(ev.line_no, []).append(alert.rule_id)

    caught = []
    missed_evasions = []
    for item in data["lines"]:
        ln = item["line_no"]
        fired = alerts_by_line.get(ln, [])
        if fired:
            caught.append({"line_no": ln, "category": item["category"], "fired": fired})
        elif item["expected_rule"] is not None:
            missed_evasions.append({
                "line_no": ln,
                "category": item["category"],
                "expected_rule": item["expected_rule"],
                "raw": item["raw"],
            })

    return {
        "total_lines": len(raw_lines),
        "caught_count": len(caught),
        "missed_count": len(missed_evasions),
        "caught": caught,
        "missed_evasions": missed_evasions,
    }


if __name__ == "__main__":
    report = run_evaluation()
    write_outputs(report)
    evasion = run_evasion_check()
    (ROOT_DIR / "docs" / "evasion_results.json").write_text(
        json.dumps(evasion, indent=2), encoding="utf-8"
    )
    print(f"Evaluation written to {ROOT_DIR / 'docs' / 'evaluation_results.md'} and .json")
    print(
        f"Evasion check: {evasion['caught_count']} lines triggered alerts, "
        f"{evasion['missed_count']} evasion lines missed (as expected)."
    )
