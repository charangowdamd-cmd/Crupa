"""Measure built-in parser and full detection pipeline throughput."""

from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

from app.data.rules.loader import load_rule_definitions  # noqa: E402
from app.detection import PerIPDetector, compile_rule  # noqa: E402
from app.parser import ParserRegistry  # noqa: E402


def _line(index: int, parser_name: str = "access") -> str:
    """Return a deterministic valid record for a selected built-in parser."""
    if parser_name == "auth":
        return f"Dec  1 12:00:{index % 60:02d} host sshd[42]: Failed password for user{index % 100} from 192.0.2.{index % 250 + 1} port 22 ssh2"
    if parser_name == "json":
        return json.dumps({"timestamp": f"2026-12-01T12:00:{index % 60:02d}Z", "src_ip": f"192.0.2.{index % 250 + 1}", "message": "request", "method": "GET", "path": f"/api/items/{index}", "status": 200})
    if parser_name == "syslog":
        return f"Dec  1 12:00:{index % 60:02d} host app[42]: request from 192.0.2.{index % 250 + 1}"
    if parser_name == "legacy":
        return f"[2026-12-01 12:00:{index % 60:02d}] 192.0.2.{index % 250 + 1} - Request completed"
    return f'192.0.2.{index % 250 + 1} - - [01/Dec/2026:12:00:{index % 60:02d} +0000] "GET /api/items/{index} HTTP/1.1" 200 128'


def run(sizes: list[int]) -> list[dict[str, object]]:
    """Benchmark each parser and detector with generated access records."""
    registry = ParserRegistry(load_plugins=False)
    definitions = load_rule_definitions()
    rules = [compile_rule(item) for item in definitions]
    results: list[dict[str, object]] = []
    for size in sizes:
        lines = [_line(index) for index in range(size)]
        for parser_name in registry.names:
            parser = registry.get(parser_name)
            parser_lines = [_line(index, parser_name) for index in range(size)]
            tracemalloc.start()
            started = time.perf_counter()
            parsed = sum(parser.parse(line, index) is not None for index, line in enumerate(parser_lines, 1))
            elapsed = time.perf_counter() - started
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            results.append({"lines": size, "stage": f"parser:{parser_name}", "events": parsed, "seconds": round(elapsed, 4), "lines_per_second": round(size / max(elapsed, 1e-9)), "peak_mib": round(peak / 1024 / 1024, 3)})
        parser = registry.get("access")
        detector = PerIPDetector(rules)
        tracemalloc.start()
        started = time.perf_counter()
        for index, line in enumerate(lines, 1):
            event = parser.parse(line, index)
            if event:
                detector.process_event(event)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        results.append({"lines": size, "stage": "full-pipeline", "events": size, "seconds": round(elapsed, 4), "lines_per_second": round(size / max(elapsed, 1e-9)), "peak_mib": round(peak / 1024 / 1024, 3)})
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[10_000, 100_000, 1_000_000])
    parser.add_argument("--output", type=Path, default=ROOT / "docs" / "throughput_benchmark.json")
    args = parser.parse_args()
    results = run(args.sizes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    table = ["# Parser and pipeline throughput", "", "| Lines | Stage | Events | Lines/s | Peak Python memory (MiB) |", "|---:|---|---:|---:|---:|"]
    table.extend(f"| {r['lines']:,} | {r['stage']} | {r['events']:,} | {r['lines_per_second']:,} | {r['peak_mib']} |" for r in results)
    table.extend(["", "Generated nginx records are deterministic. Peak memory uses Python `tracemalloc`; it excludes interpreter/native allocations. Results vary by hardware and runtime."])
    (ROOT / "docs" / "throughput_benchmark.md").write_text("\n".join(table) + "\n", encoding="utf-8")
    print("\n".join(table))


if __name__ == "__main__":
    main()
