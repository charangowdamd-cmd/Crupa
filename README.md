# CRUPA

[![CI](https://github.com/charangowdamd-cmd/Crupa/actions/workflows/ci.yml/badge.svg)](https://github.com/charangowdamd-cmd/Crupa/actions/workflows/ci.yml)
[![Python 3.10–3.12](https://img.shields.io/badge/python-3.10--3.12-blue)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

CRUPA is a local log analysis and security triage app. Scan log files, review detection alerts, and explore how the automata-based rules work. Alerts are indicators for investigation, not proof of an attack.

![CRUPA dashboard preview](docs/screenshots/overview.png)

## Start the app on Windows

1. Install **Python 3.10–3.12** and **Node.js LTS**.
2. Download or clone this repository and open its folder.
3. Double-click **`start.bat`**.
4. When the services start, open [http://localhost:5173](http://localhost:5173).

Keep the server windows open while using the app. The API docs are available at [http://localhost:8000/docs](http://localhost:8000/docs).

## Use CRUPA

1. Open **Analyze logs**.
2. Upload a `.log` or `.txt` file (up to 10 MB), or paste log lines.
3. Select **Upload & Scan** or **Scan Pasted Text**.
4. Open **Threats** to review alerts, filter results, inspect traces, or export CSV/PDF.
5. Open **Automata Lab** to step through a rule, or visit **Detection Rules** and **Response Settings** to manage detection options.

## Other ways to run

- **Docker:** `docker compose up --build`, then open [http://localhost:8080](http://localhost:8080).
- **Command line:** Install with `python -m pip install .`, then try `clpd --help`.

See the [installation guide](docs/installation.md) for setup details and the [CLI reference](docs/cli.md) for command-line usage. Keep the API on a trusted local machine unless you have configured authentication and reviewed the deployment security.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
cd frontend
npm ci
npm run build
```

## License

Apache-2.0. See [LICENSE](LICENSE).
