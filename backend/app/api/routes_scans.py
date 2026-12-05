"""Scan upload, history, alert filtering, trace, and CSV/PDF export routes."""

from __future__ import annotations

import csv
import io
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response

from app.automata import DFA, NFA, RegexCompiler, entered_accepting_steps
from app.db import Repository
from app.config import load_config
from app.enrichment import get_geoip_enricher
from app.detection import PerIPDetector, compile_rule
from app.parser import Tokenizer, parse_stream

from .deps import get_repo

router = APIRouter(prefix="/api/scans", tags=["scans"])

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
CHUNK_SIZE = 64 * 1024
ALLOWED_EXTENSIONS = {".log", ".txt"}


async def _read_upload_stream(upload: UploadFile) -> tuple[str, str]:
    filename = upload.filename or "upload.log"
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension {ext!r}. Only .log and .txt files are allowed.",
        )

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Uploaded file exceeds the 10 MB size limit.",
            )
        chunks.append(chunk)

    if total == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    text = b"".join(chunks).decode("utf-8", errors="replace")
    return filename, text


@router.post("")
async def create_scan(
    request: Request,
    file: UploadFile | None = None,
    repo: Repository = Depends(get_repo),
) -> dict[str, Any]:
    """Ingest a .log/.txt upload or pasted text, run enabled rules, and persist results."""
    filename = "pasted_log.txt"
    text: str | None = None

    if file is not None:
        filename, text = await _read_upload_stream(file)
    else:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                body = await request.json()
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid JSON body.") from exc
            if isinstance(body, dict) and isinstance(body.get("text"), str):
                text = body["text"]
                if isinstance(body.get("filename"), str) and body["filename"].strip():
                    filename = body["filename"].strip()
        else:
            form = await request.form()
            raw_field = form.get("text")
            if isinstance(raw_field, str):
                text = raw_field

    if text is None or not text.strip():
        raise HTTPException(status_code=400, detail="Provide a .log/.txt file or non-empty 'text'.")
    if len(text.encode("utf-8", errors="replace")) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Pasted log text exceeds the 10 MB size limit.")

    t0 = time.perf_counter()
    parsed = parse_stream(text.splitlines())
    tokenizer = Tokenizer()
    compiled_rules = [compile_rule(r) for r in repo.list_rules()]
    config = load_config()
    detector = PerIPDetector(compiled_rules, tokenizer=tokenizer, allowlist=config.get("allowlist", {}))

    stored_events: list[tuple[int, str, str, str, str]] = []
    all_alerts = []
    for ev in parsed.events:
        sym = tokenizer.tokenize(ev)
        stored_events.append((ev.line_no, ev.timestamp, ev.source_ip, ev.raw, sym))
        all_alerts.extend(detector.process_event(ev))

    geoip_database = config.get("geoip_database")
    if geoip_database:
        enricher = get_geoip_enricher(str(geoip_database))
        all_alerts = [replace(alert, geoip=enricher.lookup(alert.source_ip)) for alert in all_alerts]

    duration_ms = (time.perf_counter() - t0) * 1000.0
    scan_id = repo.save_scan(
        filename=filename,
        total_lines=parsed.total_lines,
        malformed_lines=parsed.malformed_count,
        duration_ms=duration_ms,
        events=stored_events,
        alerts=all_alerts,
        suppressed_count=detector.suppressed_count,
    )
    summary = repo.get_scan_summary(scan_id)
    assert summary is not None
    return summary


@router.get("")
def list_scans(repo: Repository = Depends(get_repo)) -> list[dict[str, Any]]:
    return repo.list_scans()


@router.get("/{scan_id}")
def get_scan(scan_id: int, repo: Repository = Depends(get_repo)) -> dict[str, Any]:
    summary = repo.get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    return summary


@router.get("/{scan_id}/alerts")
def get_scan_alerts(
    scan_id: int,
    severity: str | None = None,
    ip: str | None = None,
    rule: str | None = None,
    line_start: int | None = Query(default=None, ge=1),
    line_end: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: Repository = Depends(get_repo),
) -> dict[str, Any]:
    if repo.get_scan_summary(scan_id) is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    items, total = repo.list_alerts(
        scan_id=scan_id,
        severity=severity,
        ip=ip,
        rule=rule,
        line_start=line_start,
        line_end=line_end,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/{scan_id}/trace")
def get_scan_trace(
    scan_id: int,
    rule: str = Query(..., description="Rule ID"),
    ip: str = Query(..., description="Source IP"),
    repo: Repository = Depends(get_repo),
) -> dict[str, Any]:
    if repo.get_scan_summary(scan_id) is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    rule_row = repo.get_rule(rule)
    if rule_row is None:
        raise HTTPException(status_code=404, detail=f"Rule {rule!r} not found.")

    events = repo.get_ip_events(scan_id, ip)
    compiled = compile_rule(rule_row)
    symbols = [ev["symbol"] for ev in events]
    line_numbers = [ev["line_no"] for ev in events]
    raw_lines = [ev["raw"] for ev in events]

    if compiled.scope == "sequence":
        if isinstance(compiled.automaton, DFA):
            res = compiled.automaton.run(symbols)
            trace: list[str] | list[list[str]] = res.trace
            entered = entered_accepting_steps(res.trace, compiled.automaton.accepting_states)
            accepted = res.accepted
        else:
            assert isinstance(compiled.automaton, NFA)
            nfa_res = compiled.automaton.run(symbols)
            trace = [sorted(s) for s in nfa_res.trace]
            entered = entered_accepting_steps(nfa_res.trace, compiled.automaton.accepting_states)
            accepted = nfa_res.accepted
        accepting_states = sorted(compiled.automaton.accepting_states)
    else:
        assert isinstance(compiled.automaton, DFA)
        compiler = RegexCompiler()
        matches = [compiler.search(compiled.automaton, raw) for raw in raw_lines]
        trace = ["q_match" if m else compiled.automaton.start_state for m in matches]
        entered = [i + 1 for i, m in enumerate(matches) if m]
        accepted = any(matches)
        accepting_states = sorted(compiled.automaton.accepting_states)

    return {
        "scan_id": scan_id,
        "rule_id": compiled.id,
        "rule_type": compiled.rule_type,
        "source_ip": ip,
        "symbols": symbols,
        "line_numbers": line_numbers,
        "raw_lines": raw_lines,
        "trace": trace,
        "accepting_states": accepting_states,
        "entered_steps": entered,
        "accepted": accepted,
    }


@router.get("/{scan_id}/export")
def export_scan(
    scan_id: int,
    format: str = Query(..., pattern="^(csv|pdf)$"),
    repo: Repository = Depends(get_repo),
) -> Response:
    summary = repo.get_scan_summary(scan_id)
    if summary is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    alerts, _ = repo.list_alerts(scan_id=scan_id, limit=10_000, offset=0)

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "alert_id", "rule_id", "rule_name", "severity",
            "source_ip", "symbol_sequence", "line_numbers", "description",
        ])
        for a in alerts:
            writer.writerow([
                a["id"],
                a["rule_id"],
                a["rule_name"],
                a["severity"],
                a["source_ip"],
                a["symbol_sequence"],
                ",".join(str(ln) for ln in a["line_numbers"]),
                a["description"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}_alerts.csv"'},
        )

    # PDF export via reportlab
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf, pagesize=letter)
    width, height = letter
    y = height - 48
    c.setFont("Helvetica-Bold", 14)
    c.drawString(48, y, f"CLPD Scan Report #{scan_id} - {summary['filename']}")
    y -= 20
    c.setFont("Helvetica", 10)
    c.drawString(
        48,
        y,
        f"Lines: {summary['total_lines']} | Malformed: {summary['malformed_lines']} | Alerts: {len(alerts)}",
    )
    y -= 24

    for a in alerts:
        if y < 60:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = height - 48
        line_txt = f"[{a['severity']}] {a['rule_id']} ({a['source_ip']}) lines={a['line_numbers']} seq={a['symbol_sequence']}"
        c.drawString(48, y, line_txt[:105])
        y -= 15

    c.save()
    return Response(
        content=pdf_buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}_report.pdf"'},
    )
