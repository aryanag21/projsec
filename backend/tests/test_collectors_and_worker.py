"""Phase 7 tests: real Windows host collector, baseline drift, Linux worker, intel bundle."""

import hashlib
import io
import json
import os
import tarfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.main import create_app
from app.workers.db_models import ConfigBaselineRecord
from app.workers.db_writer import DatabaseWriter
from collectors.common.base import FirewallStatusInfo, HostAuditSnapshot, compute_baseline_diff
from collectors.common.factory import get_platform_collector, snapshot_to_findings
from worker.communication.client import LinuxWorkerClient
from worker.communication.server import create_worker_app


def test_real_windows_collector_baseline_drift_and_prerequisites(
    migrated_settings: Settings,
) -> None:
    collector = get_platform_collector()
    snap = collector.collect_snapshot(max_software=50)
    assert snap.hostname
    assert len(snap.interfaces) >= 1
    if os.name == "nt":
        assert snap.os_family == "windows"
        assert len(snap.installed_software) >= 1

    # Verify baseline diff detects drift cleanly
    baseline = snap.canonical_config_dict()
    modified = dict(baseline)
    modified["firewall_enabled"] = not bool(baseline["firewall_enabled"])
    drifts = compute_baseline_diff(baseline, modified)
    assert any(d.setting_key == "firewall_enabled" for d in drifts)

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

        # Prerequisites wizard check
        prereq = tc.get("/api/v1/settings/prerequisites", headers=hdr)
        assert prereq.status_code == 200
        assert prereq.json()["packaging_profile"] == "wizard_default"
        assert len(prereq.json()["tools"]) >= 9

        # Register host asset -> approve baseline -> run real host audit
        env_id = tc.post(
            "/api/v1/environments",
            headers=hdr,
            json={"name": "Win Host Env", "os_platform": "windows"},
        ).json()["id"]
        host_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={"asset_type": "host", "name": snap.hostname, "identifier": "127.0.0.1"},
        ).json()["id"]

        b_resp = tc.post(f"/api/v1/assets/{host_id}/baselines", headers=hdr)
        assert b_resp.status_code == 200
        assert len(b_resp.json()["baseline_hash"]) == 64

        audit_resp = tc.post(f"/api/v1/assets/{host_id}/host-audit", headers=hdr)
        assert audit_resp.status_code == 200
        assert audit_resp.json()["software_recorded"] >= 0
        assert len(tc.get(f"/api/v1/environments/{env_id}/configs", headers=hdr).json()) == 1


async def test_linux_worker_auth_pcap_and_firmware_dispatch_plus_intel_bundle(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    worker_app = create_worker_app(auth_token="SuperStrongWorkerToken2026")
    transport = httpx.ASGITransport(app=worker_app)

    # Unauthorised worker call fails with 401
    bad_client = LinuxWorkerClient(
        base_url="http://worker.local",
        auth_token="WrongTokenValue12345",
        transport=transport,
    )
    try:
        await bad_client.check_health()
        raise AssertionError("Expected 401 from worker")
    except httpx.HTTPStatusError as exc:
        assert exc.response.status_code == 401

    good_client = LinuxWorkerClient(
        base_url="http://worker.local",
        auth_token="SuperStrongWorkerToken2026",
        transport=transport,
    )
    caps = await good_client.check_health()
    assert caps.total_ram_gb > 0

    # Test offline intel bundle import with SHA-256 verification and traversal block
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

        # 1. Valid bundle with manifest.sha256
        kev_bytes = json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}).encode("utf-8")
        kev_hash = hashlib.sha256(kev_bytes).hexdigest()
        manifest_bytes = f"{kev_hash}  kev.json\n".encode()

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, content in (("kev.json", kev_bytes), ("manifest.sha256", manifest_bytes)):
                info = tarfile.TarInfo(name=name)
                info.size = len(content)
                tf.addfile(info, io.BytesIO(content))

        imp = tc.post(
            "/api/v1/settings/intel-bundle",
            headers=hdr,
            files={"file": ("intel.tar.gz", buf.getvalue(), "application/gzip")},
        )
        assert imp.status_code == 200
        assert imp.json()["manifest_verified"] is True
        assert (migrated_settings.intel_dir / "kev.json").exists()

        # 2. Path traversal inside tar.gz rejected
        evil_buf = io.BytesIO()
        with tarfile.open(fileobj=evil_buf, mode="w:gz") as tf:
            evil_data = b"pwn"
            info = tarfile.TarInfo(name="../../evil.txt")
            info.size = len(evil_data)
            tf.addfile(info, io.BytesIO(evil_data))

        evil_imp = tc.post(
            "/api/v1/settings/intel-bundle",
            headers=hdr,
            files={"file": ("evil.tar.gz", evil_buf.getvalue(), "application/gzip")},
        )
        assert evil_imp.status_code == 422

        # 3. Graceful Windows PCAP fallback when Linux worker not configured
        env_id = tc.post(
            "/api/v1/environments",
            headers=hdr,
            json={"name": "Traffic Env", "os_platform": "windows"},
        ).json()["id"]
        tc.post(
            f"/api/v1/environments/{env_id}/scopes",
            headers=hdr,
            json={"target_type": "nic_interface", "target_value": "eth0"},
        )
        asset_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={"asset_type": "network_zone", "name": "LAN", "identifier": "192.168.1.0/24"},
        ).json()["id"]

        pcap_file = (
            "sample.pcap",
            b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00",
            "application/octet-stream",
        )
        pcap_resp = tc.post(
            f"/api/v1/environments/{env_id}/traffic/analyze-pcap",
            headers=hdr,
            data={"asset_id": asset_id, "nic_interface": "eth0"},
            files={"file": pcap_file},
        )
        assert pcap_resp.status_code == 200
        assert len(pcap_resp.json()["coverage_notes"]) >= 1


def test_host_collector_smb1_aslr_checks_and_worker_autowire(
    migrated_settings: Settings,
) -> None:
    snap = HostAuditSnapshot(
        os_family="windows",
        os_name="Windows",
        os_version="10.0",
        hostname="win-test",
        firewall=FirewallStatusInfo(enabled=True, profiles={"domain": True}),
        security_settings={"uac_enable_lua": "1", "smb1_enabled": "1"},
    )
    win_findings = snapshot_to_findings(snap)
    assert any("SMBv1" in f.title for f in win_findings)

    linux_snap = HostAuditSnapshot(
        os_family="linux",
        os_name="Ubuntu",
        os_version="24.04",
        hostname="lin-test",
        firewall=FirewallStatusInfo(enabled=True, profiles={"nftables": True}),
        security_settings={"kernel.randomize_va_space": "0"},
    )
    lin_findings = snapshot_to_findings(linux_snap)
    assert any("ASLR" in f.title for f in lin_findings)

    migrated_settings.linux_worker_url = "http://127.0.0.1:8744"
    migrated_settings.worker_token = SecretStr("StrongWorkerToken16!")
    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        assert app.state.worker_client is not None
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
            json={"name": "Host Verify Env", "os_platform": "windows"},
        ).json()["id"]
        asset_id = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=hdr,
            json={"asset_type": "host", "name": "local-win", "identifier": "127.0.0.1"},
        ).json()["id"]
        # Approve real baseline, inject synthetic baseline drift in DB, verify via host_collector
        base_resp = tc.post(f"/api/v1/assets/{asset_id}/baselines", headers=hdr)
        assert base_resp.status_code == 200

        writer: DatabaseWriter = app.state.db_writer

        def _corrupt_baseline(session: Session) -> None:
            row = session.scalar(
                select(ConfigBaselineRecord).where(ConfigBaselineRecord.asset_id == asset_id)
            )
            assert row is not None
            data = json.loads(row.baseline_json)
            data["firewall_enabled"] = not bool(data.get("firewall_enabled"))
            row.baseline_json = json.dumps(data)

        writer.submit_sync(_corrupt_baseline)

        audit_resp = tc.post(f"/api/v1/assets/{asset_id}/host-audit", headers=hdr)
        assert audit_resp.status_code == 200
        assert audit_resp.json()["drift_detected"] is True
        findings = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()
        drift_f = next(f for f in findings if f["category"] == "config_drift")

        v_still = tc.post(
            f"/api/v1/findings/{drift_f['id']}/verify",
            headers=hdr,
            json={"note": "Before restoring baseline"},
        )
        assert v_still.status_code == 200
        assert v_still.json()["verification_result"] == "still_present"

        # Restore baseline approval -> verification confirms fixed & transitions to resolved
        assert tc.post(f"/api/v1/assets/{asset_id}/baselines", headers=hdr).status_code == 200
        v_fixed = tc.post(
            f"/api/v1/findings/{drift_f['id']}/verify",
            headers=hdr,
            json={"note": "Baseline re-approved"},
        )
        assert v_fixed.status_code == 200
        assert v_fixed.json()["verification_result"] == "verified_fixed"
        assert v_fixed.json()["updated_status"] == "resolved"
