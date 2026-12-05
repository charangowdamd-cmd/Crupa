"""FastAPI and SQLite integration tests using per-test in-memory databases."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.automata import build_r1_dfa
from app.main import create_app

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client():
    app = create_app(db_path=":memory:")
    with TestClient(app) as c:
        yield c


def test_upload_valid_and_invalid_files(client: TestClient):
    # Wrong extension -> 400
    resp_ext = client.post(
        "/api/scans",
        files={"file": ("malware.exe", b"hello", "application/octet-stream")},
    )
    assert resp_ext.status_code == 400
    assert ".log and .txt" in resp_ext.json()["detail"]

    # Empty file -> 400
    resp_empty = client.post(
        "/api/scans",
        files={"file": ("empty.log", b"", "text/plain")},
    )
    assert resp_empty.status_code == 400

    # Oversize (> 10 MB) -> 413
    oversize = b"a" * (10 * 1024 * 1024 + 1)
    resp_big = client.post(
        "/api/scans",
        files={"file": ("big.log", oversize, "text/plain")},
    )
    assert resp_big.status_code == 413

    # Valid suspicious.log upload -> 200
    susp_bytes = (ROOT / "sample_logs" / "suspicious.log").read_bytes()
    resp_ok = client.post(
        "/api/scans",
        files={"file": ("suspicious.log", susp_bytes, "text/plain")},
    )
    assert resp_ok.status_code == 200
    data = resp_ok.json()
    assert data["scan_id"] == 1
    assert data["total_lines"] == 15
    assert data["malformed_lines"] == 0
    assert data["suspicious_events"] > 0
    assert data["alerts_by_severity"].get("High", 0) >= 1


def test_pasted_text_scan_malformed_lines_and_history(client: TestClient):
    text = (
        "[2026-12-01 10:00:01] 10.0.0.1 - User login failed\n"
        "not a valid log line\n"
        "\n"
        "[2026-12-01 10:00:02] 10.0.0.1 - User login failed\n"
        "[2026-12-01 10:00:03] 10.0.0.1 - User login failed\n"
    )
    resp = client.post("/api/scans", json={"text": text, "filename": "pasted.txt"})
    assert resp.status_code == 200
    summary = resp.json()
    assert summary["malformed_lines"] == 2
    assert summary["total_lines"] == 5

    # Scan history and single-scan summary
    hist = client.get("/api/scans")
    assert hist.status_code == 200
    assert len(hist.json()) == 1
    assert hist.json()[0]["filename"] == "pasted.txt"

    single = client.get(f"/api/scans/{summary['scan_id']}")
    assert single.status_code == 200
    assert single.json()["malformed_lines"] == 2


def test_alert_filters_trace_and_exports(client: TestClient):
    susp_bytes = (ROOT / "sample_logs" / "suspicious.log").read_bytes()
    scan_id = client.post(
        "/api/scans",
        files={"file": ("suspicious.log", susp_bytes, "text/plain")},
    ).json()["scan_id"]

    # Filter by severity, ip, rule, line range, and pagination
    all_alerts = client.get(f"/api/scans/{scan_id}/alerts").json()
    assert all_alerts["total"] >= 5
    assert all_alerts["items"][0]["trace"]

    r1_only = client.get(
        f"/api/scans/{scan_id}/alerts",
        params={"rule": "R1", "ip": "192.168.1.10", "severity": "High", "line_start": 1, "line_end": 10},
    ).json()
    assert r1_only["total"] == 1
    assert r1_only["items"][0]["rule_id"] == "R1"

    paged = client.get(f"/api/scans/{scan_id}/alerts", params={"limit": 2, "offset": 1}).json()
    assert len(paged["items"]) == 2
    assert paged["offset"] == 1

    # Trace matches DFA.run()
    trace_resp = client.get(
        f"/api/scans/{scan_id}/trace",
        params={"rule": "R1", "ip": "192.168.1.10"},
    )
    assert trace_resp.status_code == 200
    trace_data = trace_resp.json()
    expected = build_r1_dfa(3).run(trace_data["symbols"])
    assert trace_data["trace"] == expected.trace

    # CSV export
    csv_resp = client.get(f"/api/scans/{scan_id}/export", params={"format": "csv"})
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "rule_id,rule_name,severity" in csv_resp.text

    # PDF export
    pdf_resp = client.get(f"/api/scans/{scan_id}/export", params={"format": "pdf"})
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")


def test_simulate_and_rule_crud_validation(client: TestClient):
    # Simulate R1 (accept & reject) and R3 (NFA)
    sim_acc = client.post("/api/simulate", json={"rule_id": "R1", "symbols": "FFFSFFF"})
    assert sim_acc.status_code == 200
    assert sim_acc.json()["accepted"] is True

    sim_rej = client.post("/api/simulate", json={"rule_id": "R1", "symbols": "FFS"})
    assert sim_rej.status_code == 200
    assert sim_rej.json()["accepted"] is False

    sim_nfa = client.post("/api/simulate", json={"rule_id": "R3", "symbols": "FNND"})
    assert sim_nfa.status_code == 200
    assert sim_nfa.json()["accepted"] is True
    assert isinstance(sim_nfa.json()["trace"][0], list)

    # Invalid symbol -> 422
    sim_bad = client.post("/api/simulate", json={"rule_id": "R1", "symbols": "FX"})
    assert sim_bad.status_code == 422

    # Automaton endpoint (including regex rule)
    auto_r5 = client.get("/api/rules/R5/automaton")
    assert auto_r5.status_code == 200
    assert "pattern" in auto_r5.json()
    assert "transitions" in auto_r5.json()

    # Rule CRUD: invalid regex & over-limit patterns -> 422
    bad_regex = client.post("/api/rules", json={
        "id": "R99", "name": "Bad", "type": "regex", "scope": "line",
        "severity": "High", "enabled": True, "definition": {"pattern": "(unclosed"},
    })
    assert bad_regex.status_code == 422

    over_len = client.post("/api/rules", json={
        "id": "R98", "name": "TooLong", "type": "regex", "scope": "line",
        "severity": "High", "enabled": True, "definition": {"pattern": "a" * 300},
    })
    assert over_len.status_code == 422

    over_states = client.post("/api/rules", json={
        "id": "R97", "name": "TooManyStates", "type": "regex", "scope": "line",
        "severity": "High", "enabled": True, "definition": {"pattern": "a?" * 128},
    })
    assert over_states.status_code == 422

    # Valid create -> update -> delete
    created = client.post("/api/rules", json={
        "id": "R7", "name": "XSS Check", "type": "regex", "scope": "line",
        "severity": "Medium", "enabled": True, "definition": {"pattern": "<script>"},
    })
    assert created.status_code == 201

    updated = client.put("/api/rules/R7", json={
        "name": "XSS Check Updated", "type": "regex", "scope": "line",
        "severity": "High", "enabled": False, "definition": {"pattern": "<script>"},
    })
    assert updated.status_code == 200
    assert updated.json()["enabled"] is False

    deleted = client.delete("/api/rules/R7")
    assert deleted.status_code == 200


def test_cors_and_benchmarks_endpoint(client: TestClient):
    ok_cors = client.get("/api/rules", headers={"Origin": "http://localhost:5173"})
    assert ok_cors.headers.get("access-control-allow-origin") == "http://localhost:5173"

    bad_cors = client.get("/api/rules", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in bad_cors.headers

    bench = client.get("/api/benchmarks")
    assert bench.status_code == 200
    assert "results" in bench.json()

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}


def test_cors_origins_and_db_path_env_vars(monkeypatch):
    from app.main import DEFAULT_CORS_ORIGINS, get_cors_origins

    assert get_cors_origins("") == DEFAULT_CORS_ORIGINS
    assert get_cors_origins(" https://clpd.vercel.app/ , http://localhost:5173 ") == [
        "https://clpd.vercel.app",
        "http://localhost:5173",
    ]

    monkeypatch.setenv("CORS_ORIGINS", "https://clpd.vercel.app")
    monkeypatch.setenv("DB_PATH", ":memory:")
    app = create_app()
    with TestClient(app) as custom_client:
        ok = custom_client.get("/api/health", headers={"Origin": "https://clpd.vercel.app"})
        assert ok.headers.get("access-control-allow-origin") == "https://clpd.vercel.app"

        blocked = custom_client.get("/api/health", headers={"Origin": "http://evil.example"})
        assert "access-control-allow-origin" not in blocked.headers
