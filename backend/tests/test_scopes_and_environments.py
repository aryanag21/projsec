"""Phase 3 Slice 3.2 tests for Environments, ScopeRules, and ScopeGate enforcement."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.errors import ScopeViolationError
from app.main import create_app
from app.scopes.gate import ScopeGate
from app.workers.db_models import ScopeRuleRecord
from shared.schemas.enums import ScanMode, ScopeTargetType, UserRole
from tests.conftest import migrate_test_database


def _make_rule(
    target_type: ScopeTargetType,
    target_value: str,
    *,
    allow_active: bool = True,
    allow_intrusive: bool = False,
) -> ScopeRuleRecord:
    return ScopeRuleRecord(
        id=f"rule-{target_type.value}-{target_value}",
        environment_id="env-1",
        target_type=target_type.value,
        target_value=target_value,
        allow_active=1 if allow_active else 0,
        allow_intrusive=1 if allow_intrusive else 0,
        created_by="admin-1",
        created_at="2026-11-26T00:00:00Z",
    )


def test_scope_gate_network_url_repo_and_ssrf_controls(tmp_path: Path) -> None:
    repo_root = tmp_path / "repos" / "app"
    repo_root.mkdir(parents=True)
    outside_dir = tmp_path / "other"
    outside_dir.mkdir(parents=True)

    rules = [
        _make_rule(
            ScopeTargetType.CIDR, "192.168.50.0/24", allow_active=True, allow_intrusive=False
        ),
        _make_rule(ScopeTargetType.URL, "https://api.corp.local:8443/v1"),
        _make_rule(ScopeTargetType.URL, "https://evil-rebind.corp.local:443/"),
        _make_rule(ScopeTargetType.REPO_PATH, str(repo_root)),
        _make_rule(ScopeTargetType.IP, "10.0.0.5", allow_active=False, allow_intrusive=False),
        _make_rule(ScopeTargetType.CIDR, "10.10.0.0/24", allow_active=True, allow_intrusive=True),
    ]

    # Simulated DNS resolver: evil-rebind resolves to 127.0.0.1 (not in scope!)
    def fake_dns(host: str) -> list[str]:
        if host == "evil-rebind.corp.local":
            return ["127.0.0.1"]
        return ["192.168.50.10"]

    gate = ScopeGate(dns_resolver=fake_dns)

    # IP inside CIDR & subnet inside CIDR succeed
    matched = gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.IP,
        target_value="192.168.50.25",
        scan_mode=ScanMode.SAFE_ACTIVE,
        user_role=UserRole.STANDARD,
    )
    assert matched.target_value == "192.168.50.0/24"

    gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.CIDR,
        target_value="192.168.50.128/25",
        scan_mode=ScanMode.SAFE_ACTIVE,
        user_role=UserRole.STANDARD,
    )

    # Out-of-scope CIDR or superset rejected
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.CIDR,
            target_value="192.168.0.0/16",
            scan_mode=ScanMode.SAFE_ACTIVE,
            user_role=UserRole.ADMIN,
        )

    # Passive-only IP rule blocks safe_active, allows passive
    gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.IP,
        target_value="10.0.0.5",
        scan_mode=ScanMode.PASSIVE,
        user_role=UserRole.STANDARD,
    )
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.IP,
            target_value="10.0.0.5",
            scan_mode=ScanMode.SAFE_ACTIVE,
            user_role=UserRole.ADMIN,
        )

    # Intrusive scan blocked for standard user even if rule allows intrusive, allowed for admin
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.IP,
            target_value="10.10.0.5",
            scan_mode=ScanMode.INTRUSIVE_APPROVED,
            user_role=UserRole.STANDARD,
        )
    gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.IP,
        target_value="10.10.0.5",
        scan_mode=ScanMode.INTRUSIVE_APPROVED,
        user_role=UserRole.ADMIN,
    )

    # URL prefix matching & DNS-rebinding/SSRF guard
    gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.URL,
        target_value="https://api.corp.local:8443/v1/users",
        scan_mode=ScanMode.SAFE_ACTIVE,
        user_role=UserRole.STANDARD,
        resolve_dns=True,
    )
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.URL,
            target_value="https://api.corp.local:8443/v1_other",
            scan_mode=ScanMode.SAFE_ACTIVE,
            user_role=UserRole.ADMIN,
        )
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.URL,
            target_value="https://evil-rebind.corp.local/admin",
            scan_mode=ScanMode.SAFE_ACTIVE,
            user_role=UserRole.ADMIN,
            resolve_dns=True,
        )

    # Repo path traversal blocked
    gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.REPO_PATH,
        target_value=str(repo_root / "src"),
        scan_mode=ScanMode.PASSIVE,
        user_role=UserRole.STANDARD,
    )
    with pytest.raises(ScopeViolationError):
        gate.assert_authorised(
            rules,
            target_type=ScopeTargetType.REPO_PATH,
            target_value=str(repo_root / ".." / ".." / "other"),
            scan_mode=ScanMode.PASSIVE,
            user_role=UserRole.ADMIN,
        )


def test_environment_and_scope_api_crud_and_rbac(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    migrate_test_database(test_settings, monkeypatch)

    repo_dir = tmp_path / "sample_repo"
    repo_dir.mkdir(parents=True)

    app = create_app(settings_override=test_settings)
    with TestClient(app) as tc:
        tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        )
        admin_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "secadmin", "password": "StrongAdminPass!2026"},
        ).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        tc.post(
            "/api/v1/auth/users",
            headers=admin_hdr,
            json={"username": "stduser", "password": "StdUserPass!2026", "role": "standard"},
        )
        std_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "stduser", "password": "StdUserPass!2026"},
        ).json()["access_token"]
        std_hdr = {"Authorization": f"Bearer {std_tok}"}

        # Standard user cannot create environments or scopes
        assert (
            tc.post(
                "/api/v1/environments",
                headers=std_hdr,
                json={"name": "Lab", "os_platform": "windows"},
            ).status_code
            == 403
        )

        # Admin creates environment & scope rules
        env_resp = tc.post(
            "/api/v1/environments",
            headers=admin_hdr,
            json={
                "name": "SMB Windows Lab",
                "description": "Primary test env",
                "os_platform": "windows",
            },
        )
        assert env_resp.status_code == 201
        env_id = env_resp.json()["id"]

        # Invalid CIDR rejected cleanly
        bad_scope = tc.post(
            f"/api/v1/environments/{env_id}/scopes",
            headers=admin_hdr,
            json={"target_type": "cidr", "target_value": "999.999.0.0/24"},
        )
        assert bad_scope.status_code == 422

        cidr_resp = tc.post(
            f"/api/v1/environments/{env_id}/scopes",
            headers=admin_hdr,
            json={
                "target_type": "cidr",
                "target_value": "192.168.100.0/24",
                "allow_active": True,
                "allow_intrusive": False,
            },
        )
        assert cidr_resp.status_code == 201
        rule_id = cidr_resp.json()["id"]

        repo_resp = tc.post(
            f"/api/v1/environments/{env_id}/scopes",
            headers=admin_hdr,
            json={"target_type": "repo_path", "target_value": str(repo_dir)},
        )
        assert repo_resp.status_code == 201

        # Validate endpoint checks allowed vs denied & audits denied attempts
        ok_check = tc.post(
            f"/api/v1/environments/{env_id}/scopes/validate",
            headers=std_hdr,
            json={
                "target_type": "ip",
                "target_value": "192.168.100.55",
                "scan_mode": "safe_active",
            },
        )
        assert ok_check.status_code == 200
        assert ok_check.json()["authorised"] is True

        bad_check = tc.post(
            f"/api/v1/environments/{env_id}/scopes/validate",
            headers=std_hdr,
            json={
                "target_type": "ip",
                "target_value": "8.8.8.8",
                "scan_mode": "safe_active",
            },
        )
        assert bad_check.status_code == 200
        assert bad_check.json()["authorised"] is False

        # Delete scope rule & environment
        assert (
            tc.delete(
                f"/api/v1/environments/{env_id}/scopes/{rule_id}", headers=admin_hdr
            ).status_code
            == 204
        )
        assert len(tc.get(f"/api/v1/environments/{env_id}/scopes", headers=std_hdr).json()) == 1
        assert tc.delete(f"/api/v1/environments/{env_id}", headers=admin_hdr).status_code == 204
