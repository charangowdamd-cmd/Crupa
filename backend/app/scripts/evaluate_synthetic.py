"""Generate deterministic labeled fixtures and evaluate rules per rule ID."""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "backend"))

from app.data.rules.loader import load_rule_definitions  # noqa: E402
from app.detection import PerIPDetector, compile_rule  # noqa: E402
from app.parser import ParserRegistry  # noqa: E402


def generate(seed: int = 17, count: int = 100) -> dict[str, object]:
    """Build a reproducible data set from each rule's positive/negative samples."""
    rng = random.Random(seed)
    fixture_dir = ROOT / "tests" / "data"
    cases: list[dict[str, object]] = []
    for rule in load_rule_definitions():
        rule_id = str(rule["id"])
        for label, suffix in ((1, "positive"), (0, "negative")):
            sample = (fixture_dir / f"{rule_id}.{suffix}.log").read_text(encoding="utf-8").splitlines()
            cases.append({"lines": sample, "label": label, "rule_id": rule_id})
    benign = ["192.0.2.44 - - [01/Dec/2026:12:00:01 +0000] \"GET /home HTTP/1.1\" 200 321", "Dec  1 12:00:02 host sshd[20]: Accepted publickey for operator from 198.51.100.25 port 22 ssh2"]
    while len(cases) < count:
        cases.append({"lines": [rng.choice(benign)], "label": 0, "rule_id": "*"})
    rng.shuffle(cases)
    return {"seed": seed, "cases": cases}


def evaluate(dataset: dict[str, object]) -> list[dict[str, object]]:
    """Calculate per-rule precision, recall, and false positive rate."""
    registry = ParserRegistry(load_plugins=False)
    rules = [compile_rule(item) for item in load_rule_definitions()]
    metrics = []
    for rule in rules:
        tp = fp = fn = tn = 0
        for case in dataset["cases"]:
            if case["rule_id"] not in (rule.id, "*"):
                continue
            detector = PerIPDetector([rule])
            fired = False
            for line_no, raw in enumerate(case["lines"], 1):
                event = None
                for parser in registry._parsers.values():
                    event = parser.parse(str(raw), line_no)
                    if event:
                        break
                if event:
                    fired |= bool(detector.process_event(event))
            expected = case["label"] == 1 and case["rule_id"] == rule.id
            tp += int(fired and expected)
            fp += int(fired and not expected)
            fn += int(expected and not fired)
            tn += int(not expected and not fired)
        metrics.append({"rule_id": rule.id, "tp": tp, "fp": fp, "fn": fn, "precision": round(tp / (tp + fp), 4) if tp + fp else 1.0, "recall": round(tp / (tp + fn), 4) if tp + fn else 1.0, "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0})
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--count", type=int, default=500)
    parser.add_argument("--dataset", type=Path, help="Optional JSON object with labeled `lines` entries")
    args = parser.parse_args()
    data = json.loads(args.dataset.read_text(encoding="utf-8")) if args.dataset else generate(args.seed, args.count)
    result = {"seed": data.get("seed", "external"), "line_count": sum(len(case["lines"]) for case in data["cases"]), "per_rule": evaluate(data)}
    (ROOT / "docs" / "evaluation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    rows = ["# Synthetic rule evaluation", "", f"Seed: `{result['seed']}` · {result['line_count']} labeled events", "", "| Rule | TP | FP | FN | Precision | Recall | False positive rate |", "|---|---:|---:|---:|---:|---:|---:|"]
    rows.extend(f"| {m['rule_id']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['precision']:.2%} | {m['recall']:.2%} | {m['false_positive_rate']:.2%} |" for m in result["per_rule"])
    rows.extend(["", "The bundled evaluation is a synthetic fixture check, not a claim of production detection accuracy. To evaluate public labeled data, provide JSON with `cases: [{lines: [raw, ...], label: 0|1, rule_id: ID}]` via `--dataset PATH`."])
    (ROOT / "docs" / "evaluation.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"Wrote docs/evaluation.md and docs/evaluation.json ({result['line_count']} events)")


if __name__ == "__main__":
    main()
