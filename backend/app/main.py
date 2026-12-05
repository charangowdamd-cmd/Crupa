"""FastAPI application factory with configurable CORS, DB_PATH, and health check."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import routes_benchmarks, routes_blocklist, routes_rules, routes_scans, routes_settings
from app.db import DEFAULT_DB_PATH, Database, Repository
from app.security import SlidingWindowLimiter, bearer_token_matches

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
        title="CRUPA — Cybersecurity Log Pattern Detector",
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
    api_token = os.getenv("CRUPA_API_TOKEN", "")
    max_request_bytes = int(os.getenv("CRUPA_MAX_REQUEST_BYTES", str(12 * 1024 * 1024)))
    limiter = SlidingWindowLimiter(int(os.getenv("CRUPA_RATE_LIMIT_PER_MINUTE", "120")))
    app.state.security_counters = {"oversized_requests": 0, "rate_limited_requests": 0, "unauthorized_requests": 0}

    @app.middleware("http")
    async def guard_requests(request, call_next):
        """Enforce optional bearer auth, request limits, and API rate limits."""
        path = request.url.path
        origin = request.headers.get("origin")
        cors_headers = (
            {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
            if origin in get_cors_origins()
            else {}
        )
        if request.method == "OPTIONS":
            return await call_next(request)
        if api_token and path.startswith("/api/") and path not in {"/api/health", "/api/auth/status"}:
            if not bearer_token_matches(request.headers.get("authorization"), api_token):
                app.state.security_counters["unauthorized_requests"] += 1
                return JSONResponse({"detail": "A valid bearer token is required."}, status_code=401, headers=cors_headers)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                is_oversized = int(content_length) > max_request_bytes
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length header."}, status_code=400, headers=cors_headers)
            if is_oversized:
                app.state.security_counters["oversized_requests"] += 1
                return JSONResponse({"detail": "Request body exceeds the configured size limit."}, status_code=413, headers=cors_headers)
        if path.startswith("/api/") and path not in {"/api/health", "/api/auth/status"}:
            client_ip = request.client.host if request.client else "unknown"
            if not limiter.allow(client_ip):
                app.state.security_counters["rate_limited_requests"] += 1
                return JSONResponse({"detail": "Request rate limit exceeded. Try again shortly."}, status_code=429, headers=cors_headers)
        return await call_next(request)

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/auth/status", tags=["authentication"])
    def auth_status() -> dict[str, bool]:
        """Tell the UI whether a local API token is required; never return it."""
        return {"required": bool(api_token)}

    @app.get("/api/auth/verify", tags=["authentication"])
    def verify_authentication() -> dict[str, bool]:
        """Confirm the request passed the bearer-token guard."""
        return {"authenticated": True}

    app.include_router(routes_scans.router)
    app.include_router(routes_rules.router)
    app.include_router(routes_benchmarks.router)
    app.include_router(routes_settings.router)
    app.include_router(routes_blocklist.router)
    return app


app = create_app()
