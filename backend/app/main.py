"""FastAPI application factory with restricted CORS and SQLite lifecycle."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import routes_benchmarks, routes_rules, routes_scans
from app.db import DEFAULT_DB_PATH, Database, Repository

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def create_app(db_path: str | Path = DEFAULT_DB_PATH) -> FastAPI:
    app = FastAPI(
        title="Cybersecurity Log Pattern Detector (CLPD)",
        version="1.0.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    db = Database(db_path=db_path)
    app.state.db = db
    app.state.repo = Repository(db)

    app.include_router(routes_scans.router)
    app.include_router(routes_rules.router)
    app.include_router(routes_benchmarks.router)
    return app


app = create_app()
