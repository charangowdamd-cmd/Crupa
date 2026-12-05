"""Parameterised SQLite queries for scans, events, alerts, and rules."""

from __future__ import annotations

import json
import ipaddress
from collections import Counter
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
                "SELECT id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note FROM rules ORDER BY id"
            ).fetchall()
            return [self._row_to_rule(r) for r in rows]

    def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note FROM rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
            return self._row_to_rule(row) if row else None

    def create_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT INTO rules (id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(rule.get("tags", [])),
                    json.dumps(rule.get("references", [])),
                    rule.get("false_positive_note", ""),
                ),
            )
            self._record_rule_audit(rule["id"], "created", None, rule)
        return self.get_rule(rule["id"])  # type: ignore[return-value]

    def import_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Insert a validated batch atomically and audit each imported rule."""
        with self._lock, self.conn:
            existing = {
                row[0]
                for row in self.conn.execute(
                    f"SELECT id FROM rules WHERE id IN ({','.join('?' for _ in rules)})",
                    [rule["id"] for rule in rules],
                ).fetchall()
            } if rules else set()
            ids = [rule["id"] for rule in rules]
            repeated = {rule_id for rule_id, count in Counter(ids).items() if count > 1}
            conflicts = existing | repeated
            if conflicts:
                raise ValueError(f"Rule IDs already exist or repeat in import: {', '.join(sorted(conflicts))}")
            for rule in rules:
                self.conn.execute(
                    "INSERT INTO rules (id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (rule["id"], rule["name"], rule.get("description", ""), rule["type"], rule["scope"], rule["severity"], int(rule.get("enabled", True)), json.dumps(rule["definition"]), json.dumps(rule.get("tags", [])), json.dumps(rule.get("references", [])), rule.get("false_positive_note", "")),
                )
                self._record_rule_audit(rule["id"], "imported", None, rule)
        return [self.get_rule(rule["id"]) for rule in rules]  # type: ignore[misc]

    def update_rule(self, rule_id: str, rule: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock, self.conn:
            before_row = self.conn.execute(
                "SELECT id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note FROM rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
            if before_row is None:
                return None
            before = self._row_to_rule(before_row)
            cur = self.conn.execute(
                """
                UPDATE rules
                SET name = ?, description = ?, type = ?, scope = ?, severity = ?, enabled = ?, definition = ?, tags_json = ?, references_json = ?, false_positive_note = ?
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
                    json.dumps(rule.get("tags", [])),
                    json.dumps(rule.get("references", [])),
                    rule.get("false_positive_note", ""),
                    rule_id,
                ),
            )
            if cur.rowcount:
                after = {**rule, "enabled": bool(rule["enabled"])}
                self._record_rule_audit(rule_id, "updated", before, after)
        if cur.rowcount == 0:
            return None
        return self.get_rule(rule_id)

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock, self.conn:
            row = self.conn.execute(
                "SELECT id, name, description, type, scope, severity, enabled, definition, tags_json, references_json, false_positive_note FROM rules WHERE id = ?",
                (rule_id,),
            ).fetchone()
            if row is None:
                return False
            before = self._row_to_rule(row)
            cur = self.conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
            if cur.rowcount:
                self._record_rule_audit(rule_id, "deleted", before, None)
        return cur.rowcount > 0

    def _record_rule_audit(
        self,
        rule_id: str,
        action: str,
        before: dict[str, Any] | None,
        after: dict[str, Any] | None,
    ) -> None:
        """Store a before/after snapshot in the caller's SQLite transaction."""
        self.conn.execute(
            "INSERT INTO rule_audit (rule_id, action, changed_at, before_json, after_json) VALUES (?, ?, ?, ?, ?)",
            (rule_id, action, datetime.now(timezone.utc).isoformat(), json.dumps(before) if before else None, json.dumps(after) if after else None),
        )

    def list_rule_audit(self, limit: int = 100, rule_id: str | None = None) -> list[dict[str, Any]]:
        """Return newest rule-change records, optionally for one rule ID."""
        limit = min(max(limit, 1), 500)
        query = "SELECT id, rule_id, action, changed_at, before_json, after_json FROM rule_audit"
        params: list[Any] = []
        if rule_id:
            query += " WHERE rule_id = ?"
            params.append(rule_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self.conn.execute(query, params).fetchall()
        return [{"id": row["id"], "rule_id": row["rule_id"], "action": row["action"], "changed_at": row["changed_at"], "before": json.loads(row["before_json"]) if row["before_json"] else None, "after": json.loads(row["after_json"]) if row["after_json"] else None} for row in rows]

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
            "tags": json.loads(row["tags_json"]) if "tags_json" in row.keys() else [],
            "references": json.loads(row["references_json"]) if "references_json" in row.keys() else [],
            "false_positive_note": row["false_positive_note"] if "false_positive_note" in row.keys() else "",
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
        suppressed_count: int = 0,
    ) -> int:
        uploaded_at = datetime.now(timezone.utc).isoformat()
        with self._lock, self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO scans (filename, uploaded_at, total_lines, malformed_lines, duration_ms, suppressed_count)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (filename, uploaded_at, total_lines, malformed_lines, round(duration_ms, 3), suppressed_count),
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
                        symbol_sequence, state_trace, line_numbers, raw_lines, description, trace, tags, geoip
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                            json.dumps(a.trace),
                            json.dumps(a.tags),
                            json.dumps(a.geoip) if a.geoip else None,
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

    def list_blocklist_candidates(
        self,
        min_severity: str = "High",
        rule_ids: list[str] | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, str]]:
        """Fetch distinct alert sources matching export filters, newest first."""
        ranks = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
        if min_severity not in ranks:
            raise ValueError(f"Unknown severity {min_severity!r}")
        severities = [name for name, rank in ranks.items() if rank >= ranks[min_severity]]
        placeholders = ",".join("?" for _ in severities)
        clauses = [f"a.severity IN ({placeholders})"]
        params: list[Any] = list(severities)
        if rule_ids:
            clauses.append(f"a.rule_id IN ({','.join('?' for _ in rule_ids)})")
            params.extend(rule_ids)
        if since:
            clauses.append("s.uploaded_at >= ?")
            params.append(since)
        if until:
            clauses.append("s.uploaded_at <= ?")
            params.append(until)
        with self._lock:
            rows = self.conn.execute(
                "SELECT DISTINCT a.source_ip, a.severity, a.rule_id, s.uploaded_at FROM alerts a JOIN scans s ON s.id=a.scan_id WHERE "
                + " AND ".join(clauses)
                + " ORDER BY s.uploaded_at DESC",
                params,
            ).fetchall()
        result, seen = [], set()
        for row in rows:
            try:
                ipaddress.ip_address(row["source_ip"])
            except ValueError:
                continue
            if row["source_ip"] not in seen:
                seen.add(row["source_ip"])
                result.append({"ip": row["source_ip"], "severity": row["severity"], "rule_id": row["rule_id"], "uploaded_at": row["uploaded_at"]})
        return result

    def get_scan_summary(self, scan_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT id, filename, uploaded_at, total_lines, malformed_lines, duration_ms, suppressed_count FROM scans WHERE id = ?",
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
                "suppressed_count": row["suppressed_count"],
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
                       symbol_sequence, state_trace, line_numbers, raw_lines, description, trace, tags, geoip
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
        states = json.loads(row["state_trace"])
        line_numbers = json.loads(row["line_numbers"])
        raw_lines = json.loads(row["raw_lines"])
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "severity": row["severity"],
            "source_ip": row["source_ip"],
            "symbol_sequence": row["symbol_sequence"],
            "state_trace": states,
            "trace": json.loads(row["trace"]) or [
                {"state": state, "line_no": line_numbers[min(index, len(line_numbers) - 1)], "raw": raw_lines[min(index, len(raw_lines) - 1)]}
                for index, state in enumerate(states)
            ] if line_numbers else [],
            "tags": json.loads(row["tags"]),
            "geoip": json.loads(row["geoip"]) if row["geoip"] else None,
            "line_numbers": line_numbers,
            "raw_lines": raw_lines,
            "description": row["description"],
        }
