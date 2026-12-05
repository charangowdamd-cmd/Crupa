"""Runtime YAML configuration with environment-backed secret resolution."""

from __future__ import annotations

import os
import json
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # JSON is a valid YAML subset and keeps base installs usable.
    yaml = None


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load optional clpd.yaml; return an empty config when it is absent."""
    config_path = Path(path or os.getenv("CLPD_CONFIG", "clpd.yaml"))
    if not config_path.exists():
        return {}
    raw = config_path.read_text(encoding="utf-8")
    if yaml is None:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Install PyYAML to read non-JSON YAML configuration") from exc
    else:
        data = yaml.safe_load(raw) or {}
    if not isinstance(data, dict):
        raise ValueError("CLPD config must be a YAML object")
    return data
