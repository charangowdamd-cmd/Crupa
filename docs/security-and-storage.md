# Local security and persistent storage

CRUPA is configured for one trusted local operator by default. The API binds to `127.0.0.1`; use `CLPD_HOST=0.0.0.0` only inside a container or behind a trusted network boundary.

## API protection

Set `CRUPA_API_TOKEN` to require `Authorization: Bearer <token>` on API routes. `/api/health` and `/api/auth/status` stay public so deployment health checks and the dashboard can start. The UI asks for the token and stores it only in the current browser session. The backend compares tokens in constant time and never includes them in API responses.

`CRUPA_RATE_LIMIT_PER_MINUTE` sets the in-memory per-client request allowance (default 120). `CRUPA_MAX_REQUEST_BYTES` rejects requests with a declared `Content-Length` above its byte limit (default 12 MiB); upload endpoints also enforce their own file limits. The rate limiter and monitoring counters are process-local, so deployments with multiple workers should put limits at a reverse proxy or API gateway too.

Configure `CORS_ORIGINS` as a comma-separated list of exact dashboard origins. Never commit secrets. For remote use, add HTTPS, secure secret management, a reviewed proxy configuration and a multi-user authentication layer before opening network access.

## Database persistence

The local default database is stored under the operating system's application-data directory. For Docker Compose, the named `crupa-data` volume maps to `/data/crupa.db`; `docker compose down` preserves that volume, while `docker compose down -v` removes it.

The Render blueprint uses `DB_PATH=/var/data/crupa.db` and mounts a persistent disk at `/var/data`. Render documents persistent disks as available on eligible paid services; check the current plan and disk billing before deploying. Set `CORS_ORIGINS` to the exact deployed frontend origin. Other hosting platforms need an attached persistent volume mounted at the directory containing `DB_PATH`; ephemeral container filesystems can lose SQLite data on redeploy.

## Tests and local artifacts

Pytest writes temporary files under `.pytest-tmp/` (configurable by `--basetemp`). The directory, browser test outputs, SQLite databases, Python caches, frontend build output and temporary folders are ignored by Git.
