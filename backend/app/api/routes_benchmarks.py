"""Benchmark results route."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter

router = APIRouter(tags=["benchmarks"])

BENCHMARKS_PATH = Path(__file__).resolve().parents[2] / "benchmarks.json"


@router.get("/api/benchmarks")
def get_benchmarks() -> dict[str, Any]:
    if BENCHMARKS_PATH.exists():
        return json.loads(BENCHMARKS_PATH.read_text(encoding="utf-8"))
    return {
        "available": False,
        "message": "No benchmark results found. Run the benchmark script to generate backend/benchmarks.json.",
        "results": [],
    }
