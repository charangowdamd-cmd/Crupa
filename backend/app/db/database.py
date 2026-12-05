"""SQLite connection management, schema initialization, and default rule seeding."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from app.data.rules.loader import load_rule_definitions

DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "default_rules.json"
_DATA_HOME = Path(os.getenv("LOCALAPPDATA", Path.home() / ".local" / "share"))
DEFAULT_DB_PATH = Path(os.getenv("DB_PATH", _DATA_HOME / "CRUPA" / "crupa.db"))

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    total_lines INTEGER NOT NULL,
    malformed_lines INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    line_no INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    raw TEXT NOT NULL,
    symbol TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_scan_ip ON events(scan_id, source_ip, line_no);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    symbol_sequence TEXT NOT NULL,
    state_trace TEXT NOT NULL,
    line_numbers TEXT NOT NULL,
    raw_lines TEXT NOT NULL,
    description TEXT NOT NULL,
    trace TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '[]',
    geoip TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_scan ON alerts(scan_id);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL,
    scope TEXT NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    definition TEXT NOT NULL
);
"""


class Database:
    """Thin SQLite wrapper supporting file-backed and :memory: databases."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        rules_seed_path: Path | None = None,
    ) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(_SCHEMA_SQL)
        alert_columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(alerts)")}
        if "trace" not in alert_columns:
            self.conn.execute("ALTER TABLE alerts ADD COLUMN trace TEXT NOT NULL DEFAULT '[]'")
            self.conn.commit()
        if "tags" not in alert_columns:
            self.conn.execute("ALTER TABLE alerts ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'")
            self.conn.commit()
        if "geoip" not in alert_columns:
            self.conn.execute("ALTER TABLE alerts ADD COLUMN geoip TEXT")
            self.conn.commit()
        scan_columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(scans)")}
        if "suppressed_count" not in scan_columns:
            self.conn.execute("ALTER TABLE scans ADD COLUMN suppressed_count INTEGER NOT NULL DEFAULT 0")
            self.conn.commit()
        self._seed_rules(rules_seed_path)

    def _seed_rules(self, seed_path: Path | None) -> None:
        if seed_path is None:
            items = load_rule_definitions()
        else:
            if not seed_path.exists():
                return
            items = json.loads(seed_path.read_text(encoding="utf-8"))
            for extra in seed_path.parent.glob("sequences/*.json"):
                loaded = json.loads(extra.read_text(encoding="utf-8"))
                items.extend(loaded if isinstance(loaded, list) else [loaded])
        with self.conn:
            for r in items:
                self.conn.execute(
                    """
                    INSERT OR IGNORE INTO rules (id, name, description, type, scope, severity, enabled, definition)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["id"],
                        r["name"],
                        r.get("description", ""),
                        r["type"],
                        r["scope"],
                        r["severity"],
                        1 if r.get("enabled", True) else 0,
                        json.dumps(r["definition"]),
                    ),
                )

    def close(self) -> None:
        self.conn.close()
