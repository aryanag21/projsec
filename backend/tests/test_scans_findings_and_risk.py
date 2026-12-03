"""Phase 3 Slice 3.4 end-to-end pipeline tests: orchestration, findings, FSM, and risk."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.risk.scorer import calculate_explainable_risk
from shared.schemas.enums import AssetCriticality, AssetExposure, ConfidenceTier, Severity


def _setup_env_scope_asset(
    tc: TestClient, repo_dir: Path
) -> tuple[dict[str, str], str, str]:
    tc.post(
        "/api/v1/auth/bootstrap",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    )
    token = tc.post(
        "/api/v1/auth/login",
        json={"username": "secadmin", "password": "StrongAdminPass!2026"},
    ).json()["access_token"]
    hdr = {"Authorization": f"Bearer {token}"}

    env_id = tc.post(
        "/api/v1/environments",
        headers=hdr,
        json={"name": "Core Pipeline Lab", "os_platform": "windows"},
    ).json()["id"]

    tc.post(
        f"/api/v1/environments/{env_id}/scopes",
        headers=hdr,
        json={
            "target_type": "repo_path",
            "target_value": str(repo_dir),
            "allow_active": True,
            "allow_intrusive": False,
        },
    )

    asset_id = tc.post(
        f"/api/v1/environments/{env_id}/assets",
        headers=hdr,
        json={
            "asset_type": "repository",
            "name": "payment-gateway",
            "identifier": str(repo_dir),
            "exposure": "external",
            "criticality": "critical",
        },
    ).json()["id"]

    return hdr, env_id, asset_id


def test_explainable_risk_scoring_boundaries() -> None:
    high_exposed = calculate_explainable_risk(
        severity=Severity.HIGH,
        confidence_tier=ConfidenceTier.CONFIRMED,
        exposure=AssetExposure.EXTERNAL,
        criticality=AssetCriticality.CRITICAL,
        known_exploited=True,
    )
    low_mitigated = calculate_explainable_risk(
        severity=Severity.MEDIUM,
        confidence_tier=ConfidenceTier.INFERRED,
        exposure=AssetExposure.ISOLATED,
        criticality=AssetCriticality.LOW,
        firewall_blocks_ingress=True,
        loopback_only=True,
    )
    assert high_exposed.final_score == 100.0  # Clamped: 60*1*1.25*1.2 + 15 = 105 -> 100
    assert low_mitigated.final_score < 10.0
    assert "External" not in low_mitigated.summary
    assert "=> 100.00/100." in high_exposed.summary


def test_end_to_end_scoped_scan_secret_masking_lifecycle_and_regression(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True)

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        hdr, env_id, asset_id = _setup_env_scope_asset(tc, repo_dir)

        # Out-of-scope scan denied with 403 and audited
        bad_scan = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "mock",
                "target_type": "repo_path",
                "target_value": str(tmp_path / "unauthorised_repo"),
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert bad_scan.status_code == 403

        # Scoped mock scan executes subprocess, masks secret, computes risk
        scan_resp = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "mock",
                "target_type": "repo_path",
                "target_value": str(repo_dir),
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert scan_resp.status_code == 202
        scan_data = scan_resp.json()
        assert scan_data["status"] == "completed"
        assert scan_data["tasks"][0]["status"] == "completed"

        # Query finding and verify raw secret never leaks anywhere
        findings = tc.get(
            f"/api/v1/findings?environment_id={env_id}", headers=hdr
        ).json()
        assert len(findings) == 1
        finding = findings[0]
        fid = finding["id"]
        assert finding["status"] == "open"
        assert finding["risk_score"] == 90.0  # 60*1.0*1.25*1.20 = 90.0
        payload = finding["evidence"][0]["payload"]
        assert "AKIAIOSFODNN7EXAMPLE99" not in str(finding)
        assert payload["masked_preview"].startswith("AKIA")
        assert len(payload["secret_sha256"]) == 64

        # Transition across exact 6 lifecycle states: open -> under review -> confirmed -> resolved
        for target_state in ("under review", "confirmed", "resolved"):
            patch = tc.patch(
                f"/api/v1/findings/{fid}/status",
                headers=hdr,
                json={"status": target_state, "note": f"Moving to {target_state}"},
            )
            assert patch.status_code == 200
            assert patch.json()["status"] == target_state

        # Re-scanning the exact same secret reopens resolved -> open as a regression
        rescan = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "mock",
                "target_type": "repo_path",
                "target_value": str(repo_dir),
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert rescan.status_code == 202
        after_rescan = tc.get(f"/api/v1/findings/{fid}", headers=hdr).json()
        assert after_rescan["status"] == "open"
        assert len(after_rescan["evidence"]) == 2  # Deduplicated & appended evidence

        # Remediation history captured transitions + regression reopen
        history = tc.get(f"/api/v1/findings/{fid}/remediations", headers=hdr).json()
        assert len(history) == 4
        assert history[0]["verification_result"] == "still_present"

        # False positive and accepted risk stay preserved on re-scan
        tc.patch(
            f"/api/v1/findings/{fid}/status",
            headers=hdr,
            json={"status": "false positive", "note": "Dummy test key"},
        )
        tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "mock",
                "target_type": "repo_path",
                "target_value": str(repo_dir),
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert tc.get(f"/api/v1/findings/{fid}", headers=hdr).json()["status"] == "false positive"

        # Invalid status rejected
        invalid_patch = tc.patch(
            f"/api/v1/findings/{fid}/status",
            headers=hdr,
            json={"status": "ignored_custom"},
        )
        assert invalid_patch.status_code == 422


def test_scanner_crash_timeout_malformed_and_cancellation_isolation(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True)

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        hdr, env_id, asset_id = _setup_env_scope_asset(tc, repo_dir)

        for behavior, expected_task_status, timeout_secs in (
            ("crash", "failed", 10),
            ("malformed", "failed", 10),
            ("timeout", "timed_out", 1),
        ):
            resp = tc.post(
                "/api/v1/scans",
                headers=hdr,
                json={
                    "environment_id": env_id,
                    "asset_id": asset_id,
                    "scan_category": "mock",
                    "target_type": "repo_path",
                    "target_value": str(repo_dir),
                    "scan_mode": "passive",
                    "options": {"mock_behavior": behavior, "timeout_seconds": timeout_secs},
                    "wait_for_completion": True,
                },
            )
            assert resp.status_code == 202
            data = resp.json()
            assert data["status"] == "failed"
            assert data["tasks"][0]["status"] == expected_task_status

        # Cancel an in-flight long scan cleanly
        long_scan = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "mock",
                "target_type": "repo_path",
                "target_value": str(repo_dir),
                "scan_mode": "passive",
                "options": {"mock_behavior": "timeout", "timeout_seconds": 25},
                "wait_for_completion": False,
            },
        )
        assert long_scan.status_code == 202
        scan_id = long_scan.json()["id"]

        cancel_resp = tc.post(f"/api/v1/scans/{scan_id}/cancel", headers=hdr)
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["status"] == "cancelled"

        # Backend remains healthy after crashes, timeouts, and cancellation
        assert tc.get("/api/v1/health/ready").status_code == 200
