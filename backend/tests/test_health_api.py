"""Phase 2 API tests for health and SQLite readiness endpoints."""

from fastapi.testclient import TestClient


def test_health_and_readiness_endpoints(client: TestClient) -> None:
    health_resp = client.get("/api/v1/health")
    assert health_resp.status_code == 200
    assert "X-Request-ID" in health_resp.headers
    health_data = health_resp.json()
    assert health_data["status"] == "ok"
    assert health_data["ai_enabled"] is False
    assert health_data["packaging_profile"] == "wizard_default"

    ready_resp = client.get("/api/v1/health/ready")
    assert ready_resp.status_code == 200
    ready_data = ready_resp.json()
    assert ready_data["status"] == "ready"
    assert ready_data["database_connected"] is True
    assert ready_data["journal_mode"].lower() == "wal"

    # Non-existent /api routes still return 404 JSON rather than SPA HTML
    missing_api = client.get("/api/v1/nonexistent-endpoint")
    assert missing_api.status_code == 404
    assert "text/html" not in missing_api.headers.get("content-type", "")

    # Built frontend SPA serves index.html at root
    spa_root = client.get("/")
    assert spa_root.status_code == 200
    assert "text/html" in spa_root.headers.get("content-type", "")
    assert "Local-First Security Auditing Platform" in spa_root.text
