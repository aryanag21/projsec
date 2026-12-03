"""Phase 5 tests: cross-layer correlation, asset priorities, and automated fix verification."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.findings.normaliser import normalise_raw_finding
from app.main import create_app
from shared.contracts.scanner import RawFindingRecord
from shared.schemas.enums import AssetType, ConfidenceTier, Severity
from shared.schemas.finding import FindingLocation


async def test_cross_layer_correlation_and_asset_prioritisation(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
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
            json={"name": "Correlation Lab", "os_platform": "windows"},
        ).json()["id"]

        # Create multi-layer assets: repo -> serves -> external API, and host -> exposes -> service
        repo_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "repository",
                "name": "checkout-repo",
                "identifier": str(repo_dir),
                "exposure": "internal",
                "criticality": "medium",
            },
        ).json()["id"]

        api_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": "application",
                "name": "Checkout API",
                "identifier": "https://checkout.local:443",
                "exposure": "external",
                "criticality": "critical",
            },
        ).json()["id"]

        tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=hdr,
            json={"source_asset_id": repo_id, "target_asset_id": api_id, "relation_type": "serves"},
        )

        # Ingest SAST CWE-89 + Dependency CVE on repo, DAST CWE-89 on API,
        # and identical secret leaked in repo + Zeek wire capture
        finding_service = app.state.finding_service
        items = [
            normalise_raw_finding(
                RawFindingRecord(
                    title="SAST SQL Injection",
                    category="sast_weakness",
                    severity=Severity.MEDIUM,
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.75,
                    source_scanner="semgrep",
                    vuln_identifiers=["CWE-89"],
                    location=FindingLocation(
                        type="file_line", file_path="app/sql.py", line_start=15
                    ),
                    evidence_type="code_snippet",
                    evidence_summary="Unsanitised SQL query",
                    description="SAST SQLi",
                    remediation="Use bind parameters.",
                ),
                environment_id=env_id,
                primary_asset_id=repo_id,
                environment_salt=env_id,
            ),
            normalise_raw_finding(
                RawFindingRecord(
                    title="DAST SQL Injection",
                    category="web_api_vulnerability",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.80,
                    source_scanner="zap",
                    vuln_identifiers=["CWE-89"],
                    location=FindingLocation(
                        type="url_endpoint",
                        endpoint="https://checkout.local:443/pay",
                        param_name="id",
                    ),
                    evidence_type="http_trace",
                    evidence_summary="SQL error observed",
                    description="DAST SQLi",
                    remediation="Use bind parameters.",
                ),
                environment_id=env_id,
                primary_asset_id=api_id,
                environment_salt=env_id,
            ),
            normalise_raw_finding(
                RawFindingRecord(
                    title="Repo Secret Leak",
                    category="secret_exposure",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.90,
                    source_scanner="gitleaks",
                    vuln_identifiers=["CWE-798"],
                    location=FindingLocation(type="secret", file_path=".env", line_start=2),
                    evidence_type="masked_secret",
                    evidence_summary="Secret in .env",
                    description="Hardcoded token",
                    remediation="Rotate token.",
                    raw_secret="SHARED_SECRET_VALUE_2026",
                ),
                environment_id=env_id,
                primary_asset_id=repo_id,
                environment_salt=env_id,
            ),
            normalise_raw_finding(
                RawFindingRecord(
                    title="Wire Secret Leak",
                    category="traffic_credential_leakage",
                    severity=Severity.CRITICAL,
                    confidence_tier=ConfidenceTier.CONFIRMED,
                    confidence_score=0.98,
                    source_scanner="zeek",
                    vuln_identifiers=["CWE-319"],
                    location=FindingLocation(
                        type="traffic_flow", src_ip="10.0.0.5", dst_ip="10.0.0.10", dst_port=80
                    ),
                    evidence_type="masked_secret",
                    evidence_summary="Cleartext auth seen on wire",
                    description="Cleartext credential",
                    remediation="Enforce TLS.",
                    raw_secret="SHARED_SECRET_VALUE_2026",
                ),
                environment_id=env_id,
                primary_asset_id=api_id,
                environment_salt=env_id,
            ),
        ]
        await finding_service.ingest_findings(items, scan_task_id=None, actor_user_id="system")

        corr_resp = tc.post(f"/api/v1/environments/{env_id}/correlate", headers=hdr)
        assert corr_resp.status_code == 200
        groups = corr_resp.json()
        corr_types = {g["correlation_type"] for g in groups}
        assert "secret_to_live_exposure" in corr_types
        assert "sast_to_dast_corroboration" in corr_types

        # Verify DAST SQLi confidence was escalated to 'confirmed' by SAST+DAST match
        all_findings = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()
        dast = next(f for f in all_findings if f["title"] == "DAST SQL Injection")
        assert dast["confidence_tier"] == "confirmed"
        assert len(tc.get(f"/api/v1/findings/{dast['id']}/related", headers=hdr).json()) >= 1

        # Verify asset priority ranks External Critical API #1
        priorities = tc.get(f"/api/v1/environments/{env_id}/priorities", headers=hdr).json()
        assert priorities[0]["asset_id"] == api_id
        assert priorities[0]["correlation_bonus"] > 0


def test_automated_fix_verification_still_present_then_verified_fixed(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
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
            json={"name": "Verify Lab", "os_platform": "windows"},
        ).json()["id"]
        tc.post(
            f"/api/v1/environments/{env_id}/scopes",
            headers=hdr,
            json={"target_type": "repo_path", "target_value": str(repo_dir)},
        )
        asset_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={
                "asset_type": AssetType.REPOSITORY.value,
                "name": "verify-repo",
                "identifier": str(repo_dir),
            },
        ).json()["id"]

        # 1. Initial scan finds issue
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
        fid = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()[0]["id"]
        tc.patch(
            f"/api/v1/findings/{fid}/status",
            headers=hdr,
            json={"status": "confirmed", "note": "Confirmed bug"},
        )

        # 2. Verify before patching -> still_present
        v1 = tc.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdr,
            json={"note": "First check before fix"},
        )
        assert v1.status_code == 200
        assert v1.json()["verification_result"] == "still_present"
        assert v1.json()["updated_status"] == "confirmed"

        # 3. Verify after patching (mock emits 0 findings) -> verified_fixed & auto-resolved
        v2 = tc.post(
            f"/api/v1/findings/{fid}/verify",
            headers=hdr,
            json={"note": "Patched secret", "options": {"mock_findings": []}},
        )
        assert v2.status_code == 200
        assert v2.json()["verification_result"] == "verified_fixed"
        assert v2.json()["updated_status"] == "resolved"
        assert tc.get(f"/api/v1/findings/{fid}", headers=hdr).json()["status"] == "resolved"
