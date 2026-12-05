"""Access packaged built-in rule definitions without filesystem assumptions."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any


def iter_rule_files() -> list[tuple[str, Any]]:
    """Return packaged JSON rule files recursively, sorted by resource path."""
    root = files("app.data.rules")
    found: list[tuple[str, Any]] = []

    def visit(directory: Any, prefix: str = "") -> None:
        for item in sorted(directory.iterdir(), key=lambda resource: resource.name):
            relative = f"{prefix}/{item.name}" if prefix else item.name
            if item.is_dir():
                visit(item, relative)
            elif item.name.endswith(".json"):
                found.append((relative, item))

    visit(root)
    return found


def load_rule_definitions() -> list[dict[str, Any]]:
    """Read and flatten every packaged built-in rule JSON file."""
    definitions = []
    for _, resource in iter_rule_files():
        data = json.loads(resource.read_text(encoding="utf-8"))
        definitions.extend(data if isinstance(data, list) else [data])
    return definitions
