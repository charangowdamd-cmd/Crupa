"""Parameterised SQLite queries for scans, events, alerts, and rules."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.detection import Alert

from .database import Database


class Repository:
    """Data-access layer using parameterised sqlite3 queries only."""

    def __init__(self, db: Database) -> None:
        self.conn = db.conn
        self._lock = db.lock

    # ---- Rules ----
    def list_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, name, description, type, scope, severity, enabled, definition FROM rules ORDER BY id"
            ).fetchall()
            return [self._row_to_rule(r) for r in rows]

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, name, description, type, scope, severity, enabled, definition FROM rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
            return self._row_to_rule(row) if row else None

    def create_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO rules (id, name, description, type, scope, severity, enabled, definition)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule["id"],
                    rule["name"],
                    rule.get("description", ""),
                    rule["type"],
                    rule["scope"],
                    rule["severity"],
                    1 if rule["enabled"] else 0,
                    json.dumps(rule["definition"]),
                ),
            )
        return self.get_rule(rule["id"])  # type: ignore[return-value]

    def update_rule(self, rule_id: str, rule: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock, self.conn:
            cur = self.conn.execute(
                """
                UPDATE rules
                SET name = ?, description = ?, type = ?, scope = ?, severity = ?, enabled = ?, definition = ?
                WHERE id = ?
                """,
                (
                    rule["name"],
                    rule.get("description", ""),
                    rule["type"],
                    rule["scope"],
                    rule["severity"],
                    1 if rule["enabled"] else 0,
                    json.dumps(rule["definition"]),
                    rule_id,
                ),
            )
        if cur.rowcount == 0:
            return None
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock, self.conn:
            cur = self.conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0

    @staticmethod
    def _row_to_rule(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "type": row["type"],
            "scope": row["scope"],
            "severity": row["severity"],
            "enabled": bool(row["enabled"]),
            "definition": json.loads(row["definition"]),
        }

    # ---- Scans, Events, Alerts ----
    def save_scan(
        self,
        filename: str,
        total_lines: int,
        malformed_lines: int,
        duration_ms: float,
        events: list[tuple[int, str, str, str, str]],
        alerts: list[Alert],
    ) -> int:
        uploaded_at = datetime.now(timezone.utc).isoformat()
        with self._lock, self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO scans (filename, uploaded_at, total_lines, malformed_lines, duration_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (filename, uploaded_at, total_lines, malformed_lines, round(duration_ms, 3)),
            )
            scan_id = int(cur.lastrowid)
            if events:
                self.conn.executemany(
                    """
                    INSERT INTO events (scan_id, line_no, timestamp, source_ip, raw, symbol)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [(scan_id, ln, ts, ip, raw, sym) for (ln, ts, ip, raw, sym) in events],
                )
            if alerts:
                self.conn.executemany(
                    """
                    INSERT INTO alerts (
                        scan_id, rule_id, rule_name, severity, source_ip,
                        symbol_sequence, state_trace, line_numbers, raw_lines, description
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            scan_id,
                            a.rule_id,
                            a.rule_name,
                            a.severity,
                            a.source_ip,
                            a.matched_symbol_sequence,
                            json.dumps(a.state_trace),
                            json.dumps(a.line_numbers),
                            json.dumps(a.raw_lines),
                            a.description,
                        )
                        for a in alerts
                    ],
                )
        return scan_id

    def list_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT s.id, s.filename, s.uploaded_at, s.total_lines, s.malformed_lines, s.duration_ms,
                       (SELECT COUNT(*) FROM alerts a WHERE a.scan_id = s.id) AS alert_count
                FROM scans s
                ORDER BY s.id DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan_summary(self, scan_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, filename, uploaded_at, total_lines, malformed_lines, duration_ms FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
            if not row:
                return None

            susp_count = self.conn.execute(
                "SELECT COUNT(*) FROM events WHERE scan_id = ? AND symbol != 'N'",
                (scan_id,),
            ).fetchone()[0]

            sev_rows = self.conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts WHERE scan_id = ? GROUP BY severity",
                (scan_id,),
            ).fetchall()
            alerts_by_severity = {r["severity"]: r["cnt"] for r in sev_rows}

            ip_rows = self.conn.execute(
                """
                SELECT source_ip, COUNT(*) AS cnt
                FROM alerts
                WHERE scan_id = ?
                GROUP BY source_ip
                ORDER BY cnt DESC, source_ip ASC
                LIMIT 10
                """,
                (scan_id,),
            ).fetchall()
            top_source_ips = [{"source_ip": r["source_ip"], "alert_count": r["cnt"]} for r in ip_rows]

            return {
                "scan_id": row["id"],
                "filename": row["filename"],
                "uploaded_at": row["uploaded_at"],
                "total_lines": row["total_lines"],
                "malformed_lines": row["malformed_lines"],
                "suspicious_events": susp_count,
                "alerts_by_severity": alerts_by_severity,
                "top_source_ips": top_source_ips,
                "duration_ms": row["duration_ms"],
            }

    def list_alerts(
        self,
        scan_id: int,
        severity: str | None = None,
        ip: str | None = None,
        rule: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["scan_id = ?"]
        params: list[Any] = [scan_id]
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if ip:
            where.append("source_ip = ?")
            params.append(ip)
        if rule:
            where.append("rule_id = ?")
            params.append(rule)

        where_sql = " AND ".join(where)
        with self._lock:
            rows = self.conn.execute(
                f"""
                SELECT id, scan_id, rule_id, rule_name, severity, source_ip,
                       symbol_sequence, state_trace, line_numbers, raw_lines, description
                FROM alerts
                WHERE {where_sql}
                ORDER BY id ASC
                """,
                params,
            ).fetchall()

        items = [self._row_to_alert(r) for r in rows]
        if line_start is not None or line_end is not None:
            filtered = []
            for item in items:
                lns = item["line_numbers"]
                last_ln = lns[-1] if lns else 0
                if line_start is not None and last_ln < line_start:
                    continue
                if line_end is not None and last_ln > line_end:
                    continue
                filtered.append(item)
            items = filtered

        total = len(items)
        return items[offset : offset + limit], total

    def get_ip_events(self, scan_id: int, source_ip: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT line_no, timestamp, source_ip, raw, symbol
                FROM events
                WHERE scan_id = ? AND source_ip = ?
                ORDER BY line_no ASC
                """,
                (scan_id, source_ip),
            ).fetchall()
            return [dict(r) for r in rows]

    @staticmethod
    def _row_to_alert(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "severity": row["severity"],
            "source_ip": row["source_ip"],
            "symbol_sequence": row["symbol_sequence"],
            "state_trace": json.loads(row["state_trace"]),
            "line_numbers": json.loads(row["line_numbers"]),
            "raw_lines": json.loads(row["raw_lines"]),
            "description": row["description"],
        }
