"""Regression coverage for API guards and rule-management workflows."""

from fastapi.testclient import TestClient

from app.main import create_app


def test_bearer_auth_is_optional_and_enforced(monkeypatch, tmp_path):
    monkeypatch.setenv("CRUPA_API_TOKEN", "test-only-secret")
    monkeypatch.setenv("CRUPA_RATE_LIMIT_PER_MINUTE", "120")
    with TestClient(create_app(tmp_path / "auth.db")) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/auth/status").json() == {"required": True}
        assert client.get("/api/rules").status_code == 401
        headers = {"Authorization": "Bearer test-only-secret"}
        assert client.get("/api/auth/verify", headers=headers).json() == {"authenticated": True}
        assert client.get("/api/rules", headers=headers).status_code == 200


def test_request_size_and_rate_guards(monkeypatch, tmp_path):
    monkeypatch.delenv("CRUPA_API_TOKEN", raising=False)
    monkeypatch.setenv("CRUPA_MAX_REQUEST_BYTES", "32")
    monkeypatch.setenv("CRUPA_RATE_LIMIT_PER_MINUTE", "1")
    with TestClient(create_app(tmp_path / "guards.db")) as client:
        assert client.get("/api/rules", headers={"Content-Length": "33"}).status_code == 413
        assert client.get("/api/rules").status_code == 200
        assert client.get("/api/rules").status_code == 429


def test_rule_import_export_fixture_testing_and_audit(monkeypatch, tmp_path):
    monkeypatch.delenv("CRUPA_API_TOKEN", raising=False)
    monkeypatch.setenv("CRUPA_RATE_LIMIT_PER_MINUTE", "120")
    with TestClient(create_app(tmp_path / "rules.db")) as client:
        rule = {
            "id": "TEST-IMPORT-WORKFLOW",
            "name": "Fixture marker",
            "description": "Test fixture route",
            "type": "regex",
            "scope": "line",
            "severity": "Medium",
            "enabled": True,
            "definition": {"pattern": "fixture-marker", "ignore_case": True},
            "tags": ["T1078"],
            "references": ["https://example.test/rule"],
            "false_positive_note": "Confirm approved maintenance.",
        }
        created = client.post("/api/rules/import", json={"rules": [rule]})
        assert created.status_code == 201
        assert created.json()["imported"] == 1
        exported = client.get("/api/rules/export").json()
        exported_rule = next(item for item in exported["rules"] if item["id"] == rule["id"])
        assert exported_rule["tags"] == ["T1078"]
        assert exported_rule["references"] == rule["references"]
        assert exported_rule["false_positive_note"] == rule["false_positive_note"]
        assert client.post("/api/rules/import", json={"rules": [rule]}).status_code == 409
        tested = client.post(
            f"/api/rules/{rule['id']}/test",
            json={"format": "legacy", "lines": ["[2026-12-01 10:00:01] 192.0.2.5 - fixture-marker"]},
        )
        assert tested.status_code == 200
        assert tested.json()["matched"] is True
        history = client.get("/api/rules/audit", params={"rule_id": rule["id"]}).json()
        assert history[0]["action"] == "imported"
