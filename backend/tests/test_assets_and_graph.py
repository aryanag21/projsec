"""Phase 3 Slice 3.3 tests for asset CRUD, NetworkX graph hydration, and attack paths."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_asset_inventory_relationships_and_graph_rehydration_on_restart(
    migrated_settings: Settings,
) -> None:
    # First boot: create environment, assets, and directed edges
    app1 = create_app(settings_override=migrated_settings)
    with TestClient(app1) as tc:
        tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        )
        tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        env_id = tc.post(
            "/api/v1/environments",
            headers=hdr,
            json={"name": "IoT Prod", "os_platform": "windows"},
        ).json()["id"]

        repo = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "repository",
                "name": "gateway-api-repo",
                "identifier": "C:/repos/gateway-api",
                "exposure": "internal",
                "criticality": "medium",
            },
        )
        assert repo.status_code == 201
        repo_id = repo.json()["id"]

        api_app = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "application",
                "name": "Gateway Public API",
                "identifier": "https://gw.example.local:443/",
                "exposure": "external",
                "criticality": "high",
            },
        )
        assert api_app.status_code == 201
        api_id = api_app.json()["id"]

        db_host = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "host",
                "name": "Internal DB Server",
                "identifier": "192.168.10.40",
                "exposure": "internal",
                "criticality": "critical",
            },
        )
        assert db_host.status_code == 201
        db_id = db_host.json()["id"]

        # Duplicate identifier blocked
        dup = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "host",
                "name": "Duplicate",
                "identifier": "192.168.10.40",
            },
        )
        assert dup.status_code == 409

        # Connect repo -> serves -> api_app and api_app -> depends_on -> db_host
        r1 = tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=hdr,
            json={
                "source_asset_id": repo_id,
                "target_asset_id": api_id,
                "relation_type": "serves",
            },
        )
        assert r1.status_code == 201

        r2 = tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=hdr,
            json={
                "source_asset_id": api_id,
                "target_asset_id": db_id,
                "relation_type": "depends_on",
            },
        )
        assert r2.status_code == 201

        # Self-loop blocked
        assert (
            tc.post(
                f"/api/v1/environments/{env_id}/relationships",
                headers=hdr,
                json={
                    "source_asset_id": api_id,
                    "target_asset_id": api_id,
                    "relation_type": "serves",
                },
            ).status_code
            == 422
        )

    # Second boot (simulated restart): NetworkX must hydrate completely from SQLite
    app2 = create_app(settings_override=migrated_settings)
    with TestClient(app2) as tc2:
        tok2 = tc2.post(
            "/api/v1/auth/login",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        ).json()["access_token"]
        hdr2 = {"Authorization": f"Bearer {tok2}"}

        graph_resp = tc2.get(f"/api/v1/assets/{api_id}/graph?depth=2", headers=hdr2)
        assert graph_resp.status_code == 200
        graph_data = graph_resp.json()
        assert len(graph_data["nodes"]) == 3
        assert len(graph_data["edges"]) == 2

        paths_resp = tc2.get(f"/api/v1/environments/{env_id}/attack-paths", headers=hdr2)
        assert paths_resp.status_code == 200
        paths = paths_resp.json()
        assert any(
            p["entry_asset_id"] == api_id and p["target_asset_id"] == db_id for p in paths
        )

        # Update & delete asset removes node from NetworkX cleanly
        patch_resp = tc2.patch(
            f"/api/v1/assets/{repo_id}",
            headers=hdr2,
            json={"criticality": "high"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["criticality"] == "high"

        del_resp = tc2.delete(f"/api/v1/assets/{repo_id}", headers=hdr2)
        assert del_resp.status_code == 204
        after_del = tc2.get(f"/api/v1/assets/{api_id}/graph?depth=2", headers=hdr2).json()
        assert {n["id"] for n in after_del["nodes"]} == {api_id, db_id}
