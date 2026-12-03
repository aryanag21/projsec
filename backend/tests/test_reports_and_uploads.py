"""Phase 6 backend tests: PDF/JSON report export, firmware upload, dependencies, AI guard."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_pdf_json_reports_firmware_upload_dependencies_and_ai_guard(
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
            json={"name": "Reporting Lab", "os_platform": "windows"},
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
                "asset_type": "repository",
                "name": "rep-repo",
                "identifier": str(repo_dir),
            },
        ).json()["id"]

        # Generate finding via mock scan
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

        # Firmware upload sanitises traversal path & computes SHA-256
        fw_file = ("../../evil_router.bin", b"SQUASHFS_HEADER_BYTES", "application/octet-stream")
        fw_resp = tc.post(
            f"/api/v1/environments/{env_id}/firmware/upload",
            headers=hdr,
            files={"file": fw_file},
        )
        assert fw_resp.status_code == 201
        fw_data = fw_resp.json()
        assert fw_data["asset"]["name"] == "evil_router.bin"
        assert ".." not in fw_data["stored_path"]
        assert len(fw_data["sha256"]) == 64

        # Dependencies endpoint returns empty list cleanly when no SCA run yet
        deps_resp = tc.get(f"/api/v1/environments/{env_id}/dependencies", headers=hdr)
        assert deps_resp.status_code == 200
        assert deps_resp.json() == []

        # Deterministic explanation succeeds; AI helper blocked by default
        fid = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()[0]["id"]
        exp_ok = tc.get(f"/api/v1/findings/{fid}/explain", headers=hdr)
        assert exp_ok.status_code == 200
        assert exp_ok.json()["source"] == "deterministic_engine"

        exp_ai = tc.get(f"/api/v1/findings/{fid}/explain?use_ai=true", headers=hdr)
        assert exp_ai.status_code == 403

        # Generate JSON & PDF reports with title_note and verify download
        json_rep = tc.post(
            f"/api/v1/environments/{env_id}/reports",
            headers=hdr,
            json={"report_format": "json", "title_note": "Q4 Executive Assessment"},
        )
        assert json_rep.status_code == 201
        json_dl = tc.get(
            f"/api/v1/reports/{json_rep.json()['id']}/download", headers=hdr
        )
        assert json_dl.status_code == 200
        rep_body = json_dl.json()
        assert rep_body["title_note"] == "Q4 Executive Assessment"
        assert rep_body["summary"]["total_findings"] == 1
        assert "AKIAIOSFODNN7EXAMPLE99" not in str(rep_body)
        assert len(rep_body["coverage_limitations"]) >= 1

        pdf_rep = tc.post(
            f"/api/v1/environments/{env_id}/reports",
            headers=hdr,
            json={"report_format": "pdf", "title_note": "Q4 Executive Assessment"},
        )
        assert pdf_rep.status_code == 201
        pdf_dl = tc.get(
            f"/api/v1/reports/{pdf_rep.json()['id']}/download", headers=hdr
        )
        assert pdf_dl.status_code == 200
        assert pdf_dl.content.startswith(b"%PDF-1.")
        assert len(tc.get(f"/api/v1/environments/{env_id}/reports", headers=hdr).json()) == 2


def test_firmware_hash_scope_resolves_uploaded_binary_path_for_scanner(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    bw_script = tools_dir / "sim_binwalk.py"
    bw_script.write_text(
        """import json, sys
from pathlib import Path

args = sys.argv[1:]
if args and args[0] == "--version":
    print("binwalk 3.1.0")
    sys.exit(0)
out_json = Path(args[args.index("-l") + 1])
fw_file = Path(args[-1])
assert fw_file.is_file(), f"Expected real firmware file on disk, got {fw_file}"
out_json.write_text(json.dumps([{"Offset": 0, "Description": "Squashfs"}]), encoding="utf-8")
""",
        encoding="utf-8",
    )
    (tools_dir / "binwalk3.bat").write_text(
        f'@"{sys.executable}" "{bw_script}" %*\n', encoding="utf-8"
    )
    migrated_settings.tools_dir = tools_dir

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
            json={"name": "Firmware Hash Env", "os_platform": "windows"},
        ).json()["id"]
        fw_resp = tc.post(
            f"/api/v1/environments/{env_id}/firmware/upload",
            headers=hdr,
            files={"file": ("router.bin", b"FW_PAYLOAD_BYTES", "application/octet-stream")},
        )
        assert fw_resp.status_code == 201
        fw_data = fw_resp.json()
        sha = fw_data["sha256"]
        asset_id = fw_data["asset"]["id"]

        assert (
            tc.post(
                f"/api/v1/environments/{env_id}/scopes",
                headers=hdr,
                json={"target_type": "firmware_hash", "target_value": sha},
            ).status_code
            == 201
        )
        scan_resp = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "firmware",
                "target_type": "firmware_hash",
                "target_value": sha,
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert scan_resp.status_code == 202
        assert scan_resp.json()["status"] == "completed"
        findings = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()
        assert any(f["category"] == "firmware_structure" for f in findings)
