"""Compare backtracking regex growth with CLPD's compiled automaton search."""

from __future__ import annotations

import multiprocessing as mp
import re
import time
from pathlib import Path

from app.automata import RegexCompiler


PATTERN = r"(a|aa)*b"


def _stdlib_match(pattern: str, text: str, result_queue) -> None:
    """Run one Python re match in an isolated process for timeout safety."""
    started = time.perf_counter()
    re.search(pattern, text)
    result_queue.put(time.perf_counter() - started)


def _timed_re(pattern: str, text: str, timeout: float = 2.0) -> float | None:
    """Return elapsed re time, or None when the worker exceeds timeout."""
    queue = mp.Queue()
    process = mp.Process(target=_stdlib_match, args=(pattern, text, queue))
    process.start()
    process.join(timeout)
    if process.is_alive():
        process.terminate()
        process.join()
        return None
    return queue.get() if not queue.empty() else None


def run(lengths: list[int] | None = None, output_dir: Path | None = None) -> list[dict[str, float | int | None]]:
    """Benchmark both engines and save a Markdown table and SVG chart."""
    lengths = lengths or [8, 12, 16, 20, 24, 28]
    output_dir = output_dir or Path(__file__).resolve().parents[3] / "docs"
    output_dir.mkdir(parents=True, exist_ok=True)
    compiler = RegexCompiler()
    automaton = compiler.compile(PATTERN, search_mode=True)
    results = []
    for length in lengths:
        text = "a" * length + "c"
        start = time.perf_counter()
        compiler.search(automaton, text)
        automata_seconds = time.perf_counter() - start
        results.append({"input_length": length, "python_re_seconds": _timed_re(PATTERN, text), "automata_seconds": automata_seconds})
    rows = ["| Input characters | Python `re` (seconds) | CRUPA automata (seconds) |", "|---:|---:|---:|"]
    for item in results:
        re_time = item["python_re_seconds"]
        rows.append(f"| {item['input_length']} | {'timeout (>2s)' if re_time is None else f'{re_time:.6f}'} | {item['automata_seconds']:.6f} |")
    (output_dir / "redos_benchmark.md").write_text("# ReDoS scaling demonstration\n\n" + "\n".join(rows) + "\n\nPython `re` is executed in a subprocess with a two-second timeout. Times are machine-specific; this is a demonstration, not a universal benchmark claim.\n", encoding="utf-8")
    _write_chart(results, output_dir / "redos_benchmark.svg")
    return results


def _write_chart(results: list[dict], path: Path) -> None:
    """Write a dependency-free SVG line chart with logarithmic time labels."""
    points = []
    for series, key, color in (("Python re", "python_re_seconds", "#d06453"), ("CRUPA DFA", "automata_seconds", "#208b78")):
        coords = []
        for index, item in enumerate(results):
            value = item[key]
            if value is not None:
                x = 90 + index * (720 / max(1, len(results) - 1))
                y = 330 - min(260, max(0, float(value) * 65))
                coords.append(f"{x:.1f},{y:.1f}")
        points.append(f'<polyline fill="none" stroke="{color}" stroke-width="4" points="{" ".join(coords)}"/><text x="690" y="{75 if series == "Python re" else 105}" fill="{color}" font-family="Arial" font-size="16">{series}</text>')
    path.write_text('<svg xmlns="http://www.w3.org/2000/svg" width="900" height="390"><rect width="100%" height="100%" fill="white"/><text x="45" y="30" font-family="Arial" font-size="20">Time vs crafted input length</text><path d="M70 60V330H850" fill="none" stroke="#9aa"/><text x="400" y="375" font-family="Arial">Input length</text>' + "".join(points) + '</svg>', encoding="utf-8")


if __name__ == "__main__":
    run()
