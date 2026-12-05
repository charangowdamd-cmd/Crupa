# Installation

## Python package

Python 3.10–3.12 is supported by CI. From a fresh clone:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install .
clpd --help
clpd rules list
clpd scan sample_logs/suspicious.log --format auto
```

For contributors use `python -m pip install -e ".[dev]"`. Built-in rule JSON files ship inside the `app.data.rules` package and are loaded with `importlib.resources`.

## Docker Compose

Create the logs directory, then run:

```bash
mkdir -p logs
docker compose up --build
```

The frontend is available at `http://localhost:8080`; the API is served behind it. SQLite persists in the `crupa-data` volume. Mount log files under `./logs` for local CLI or tail workflows. `clpd.yaml` is mounted read-only into the API container; edit the host file to configure allowlists. Put integration credentials in environment variables. Containers run as a non-root API user; the frontend uses Nginx.

## Verify source installs

Packaging verification requires setuptools and wheel to be downloadable by pip in an isolated build environment. In an environment with package-index access, run the clean-venv commands documented in [the Phase 2 release verification checklist](release-verification.md). If your environment is offline, install setuptools/wheel from your approved wheelhouse first.
