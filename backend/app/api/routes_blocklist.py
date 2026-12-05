"""HTTP blocklist export for review; output is text and never executed."""

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse

from app.blocklist import filter_allowed, format_blocklist
from app.config import load_config
from app.db import Repository

from .deps import get_repo
from fastapi import Depends

router = APIRouter(prefix="/api/blocklist", tags=["blocklist"])


@router.get("/export", response_class=PlainTextResponse)
def export_blocklist(
    repo: Repository = Depends(get_repo),
    min_severity: str = Query(default="High", pattern="^(Low|Medium|High|Critical)$"),
    rules: str | None = None,
    since: str | None = None,
    until: str | None = None,
    format: str = Query(default="plain", pattern="^(plain|nginx|iptables|nftables|fail2ban)$"),
) -> PlainTextResponse:
    """Generate a filtered, de-duplicated blocklist for analyst review."""
    try:
        records = repo.list_blocklist_candidates(min_severity, [item.strip() for item in (rules or "").split(",") if item.strip()] or None, since, until)
        ips = filter_allowed(records, load_config().get("allowlist", {}))
        return PlainTextResponse(format_blocklist(ips, format), headers={"Content-Disposition": "attachment; filename=crupa-blocklist.txt"})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
