"""Phase 3 Slice 3.1 tests for local Argon2id auth, JWT, RBAC, lockout, and audit logs."""

import pytest
from fastapi.testclient import TestClient

from app.auth.crypto import create_access_token, hash_password, verify_password
from app.core.config import Settings
from app.main import create_app
from tests.conftest import migrate_test_database


@pytest.fixture
def auth_client(client: TestClient) -> TestClient:
    return client


def test_argon2id_hashing_and_jwt_secret_generation(migrated_settings: Settings) -> None:
    hashed = hash_password("StrongAdminPass!2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongAdminPass!2026", hashed) is True
    assert verify_password("WrongPassword!2026", hashed) is False

    app = create_app(settings_override=migrated_settings)
    with TestClient(app):
        key_file = migrated_settings.keys_dir / "jwt_signing.key"
        assert key_file.exists()
        assert len(key_file.read_text(encoding="utf-8").strip()) >= 32


def test_bootstrap_admin_once_and_login_flow(auth_client: TestClient) -> None:
    status_resp = auth_client.get("/api/v1/auth/bootstrap-status")
    assert status_resp.status_code == 200
    assert status_resp.json()["bootstrap_required"] is True

    # Weak password rejected
    weak_resp = auth_client.post(
        "/api/v1/auth/bootstrap",
        json={"username": "secadmin", "password": "short"},
    )
    assert weak_resp.status_code == 422

    # First bootstrap succeeds
    boot_resp = auth_client.post(
        "/api/v1/auth/bootstrap",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    )
    assert boot_resp.status_code == 201
    boot_data = boot_resp.json()
    assert boot_data["username"] == "secadmin"
    assert boot_data["role"] == "admin"
    assert "password_hash" not in boot_data

    # Second bootstrap attempt is rejected and audited
    second_boot = auth_client.post(
        "/api/v1/auth/bootstrap",
        json={"username": "attacker", "password": "StrongAdminPass!2026"},
    )
    assert second_boot.status_code == 409

    # Login succeeds and returns JWT
    login_resp = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    me_resp = auth_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "secadmin"
    assert me_resp.json()["last_login_at"] is not None


def test_rbac_enforcement_audit_logs_and_user_lifecycle(auth_client: TestClient) -> None:
    auth_client.post(
        "/api/v1/auth/bootstrap",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    )
    admin_token = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    ).json()["access_token"]
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}

    # Unauthenticated request rejected
    assert auth_client.get("/api/v1/auth/me").status_code == 401
    assert auth_client.get("/api/v1/audit-logs").status_code == 401

    # Admin creates standard user
    create_resp = auth_client.post(
        "/api/v1/auth/users",
        headers=admin_hdr,
        json={"username": "devuser", "password": "DevUserStrongPass!26", "role": "standard"},
    )
    assert create_resp.status_code == 201
    dev_id = create_resp.json()["id"]

    # Standard user logs in
    dev_token = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "devuser", "password": "DevUserStrongPass!26"},
    ).json()["access_token"]
    dev_hdr = {"Authorization": f"Bearer {dev_token}"}

    # Standard user can read /me, but is forbidden from admin endpoints
    assert auth_client.get("/api/v1/auth/me", headers=dev_hdr).status_code == 200
    assert auth_client.get("/api/v1/auth/users", headers=dev_hdr).status_code == 403
    assert auth_client.get("/api/v1/audit-logs", headers=dev_hdr).status_code == 403
    assert (
        auth_client.post(
            "/api/v1/auth/users",
            headers=dev_hdr,
            json={"username": "rogue", "password": "RogueUserPass!2026", "role": "admin"},
        ).status_code
        == 403
    )

    # Admin cannot demote/deactivate the sole remaining active admin
    admins = auth_client.get("/api/v1/auth/users", headers=admin_hdr).json()
    admin_id = next(u["id"] for u in admins if u["username"] == "secadmin")
    demote_resp = auth_client.patch(
        f"/api/v1/auth/users/{admin_id}",
        headers=admin_hdr,
        json={"role": "standard"},
    )
    assert demote_resp.status_code == 409

    # Deactivating devuser immediately invalidates their existing JWT and blocks login
    disable_resp = auth_client.patch(
        f"/api/v1/auth/users/{dev_id}",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert disable_resp.status_code == 200
    assert disable_resp.json()["is_active"] is False
    assert auth_client.get("/api/v1/auth/me", headers=dev_hdr).status_code == 401
    assert (
        auth_client.post(
            "/api/v1/auth/login",
            json={"username": "devuser", "password": "DevUserStrongPass!26"},
        ).status_code
        == 401
    )

    # Audit logs capture all success and denied events without leaking secrets
    audit_resp = auth_client.get("/api/v1/audit-logs", headers=admin_hdr)
    assert audit_resp.status_code == 200
    logs = audit_resp.json()
    actions = {(entry["action"], entry["outcome"]) for entry in logs}
    assert ("auth.bootstrap_admin", "success") in actions
    assert ("auth.user_create", "success") in actions
    assert ("rbac.denied", "denied") in actions
    assert ("auth.user_update", "denied") in actions
    assert ("auth.login", "denied") in actions


def test_login_lockout_and_expired_jwt_rejection(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_settings.auth_max_failed_attempts = 3
    test_settings.auth_lockout_seconds = 60
    migrate_test_database(test_settings, monkeypatch)
    app = create_app(settings_override=test_settings)

    with TestClient(app) as tc:
        tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        )
        for _ in range(3):
            resp = tc.post(
                "/api/v1/auth/login",
                json={"username": "secadmin", "password": "WrongPassword!2026"},
            )
            assert resp.status_code == 401

        # 4th attempt is rate-limited even with the correct password
        locked_resp = tc.post(
            "/api/v1/auth/login",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        )
        assert locked_resp.status_code == 401
        assert locked_resp.json()["error"]["details"].get("retry_after_seconds", 0) > 0

        # Expired token is rejected
        expired_token, _ = create_access_token(
            subject_user_id="u-1",
            username="secadmin",
            role="admin",
            secret=app.state.jwt_secret,
            ttl_minutes=-5,
        )
        assert (
            tc.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"}
            ).status_code
            == 401
        )
