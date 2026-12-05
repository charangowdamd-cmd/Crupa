"""Local allowlist editing and redacted alert-sink health status."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Any

import json
try:
    import yaml
except ImportError:
    yaml = None
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.config import load_config

router = APIRouter(prefix="/api/settings", tags=["settings"])


class AllowlistPayload(BaseModel):
    """Allowlisted values used to suppress matching findings."""

    ips: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)


@router.get("")
def get_settings() -> dict[str, Any]:
    """Return configured allowlists and redacted sink readiness flags."""
    config = load_config()
    sinks = config.get("sinks", {})
    return {
        "allowlist": config.get("allowlist", {}),
        "sinks": {
            "slack": bool(os.getenv(sinks.get("slack", {}).get("webhook_env", "CRUPA_SLACK_WEBHOOK"))),
            "discord": bool(os.getenv(sinks.get("discord", {}).get("webhook_env", "CRUPA_DISCORD_WEBHOOK"))),
            "telegram": bool(os.getenv(sinks.get("telegram", {}).get("token_env", "CRUPA_TELEGRAM_BOT_TOKEN")) and os.getenv(sinks.get("telegram", {}).get("chat_id_env", "CRUPA_TELEGRAM_CHAT_ID"))),
            "jsonl": bool(config.get("sinks", {}).get("jsonl", {}).get("path")),
        },
    }


@router.put("/allowlist")
def update_allowlist(payload: AllowlistPayload) -> dict[str, Any]:
    """Validate and persist allowlist settings in the active clpd.yaml."""
    for address in payload.ips:
        try:
            ipaddress.ip_address(address)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid IP address: {address}") from exc
    for network in payload.cidrs:
        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid CIDR range: {network}") from exc
    config = load_config()
    config["allowlist"] = payload.model_dump()
    target = Path(os.getenv("CLPD_CONFIG", "clpd.yaml"))
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = yaml.safe_dump(config, sort_keys=False) if yaml is not None else json.dumps(config, indent=2)
    target.write_text(serialized, encoding="utf-8")
    return {"allowlist": config["allowlist"]}
