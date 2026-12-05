"""FastAPI application factory with configurable CORS, DB_PATH, and health check."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import routes_benchmarks, routes_blocklist, routes_rules, routes_scans, routes_settings
from app.db import DEFAULT_DB_PATH, Database, Repository

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def get_cors_origins(raw: str | None = None) -> list[str]:
    """Parse comma-separated CORS_ORIGINS env var, falling back to localhost defaults."""
    value = os.getenv("CORS_ORIGINS", "") if raw is None else raw
    origins = [item.strip().rstrip("/") for item in value.split(",") if item.strip()]
    return origins or list(DEFAULT_CORS_ORIGINS)


def create_app(db_path: str | Path | None = None) -> FastAPI:
    resolved_db: str | Path = (
        db_path if db_path is not None else (os.getenv("DB_PATH") or DEFAULT_DB_PATH)
    )
    app = FastAPI(
        title="Cybersecurity Log Pattern Detector (CLPD)",
        version="1.0.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_cors_origins(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    db = Database(db_path=resolved_db)
    app.state.db = db
    app.state.repo = Repository(db)

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(routes_scans.router)
    app.include_router(routes_rules.router)
    app.include_router(routes_benchmarks.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_blocklist.router)
    return app


app = create_app()
