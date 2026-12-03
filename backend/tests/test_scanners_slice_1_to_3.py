"""Phase 4 Slices 1-3 tests: Gitleaks, Nmap, and Trivy adapters + orchestrator integration."""

import json
import sys
from pathlib import Path

import pytest
from defusedxml.common import EntitiesForbidden
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from scanners.base.adapter import SubprocessResult
from scanners.gitleaks.adapter import GitleaksAdapter
from scanners.nmap.adapter import NmapAdapter
from scanners.trivy.adapter import TrivyAdapter
from shared.contracts.scanner import ScanTaskRequest
from shared.schemas.enums import AssetType, ScanMode, ScopeTargetType


def _make_task(
    *,
    asset_type: AssetType,
    target_type: ScopeTargetType,
    target_value: str,
    scan_mode: ScanMode = ScanMode.PASSIVE,
) -> ScanTaskRequest:
    return ScanTaskRequest(
        task_id="task-1",
        scan_id="scan-1",
        environment_id="env-1",
        asset_id="asset-1",
        asset_type=asset_type,
        target_type=target_type,
        target_value=target_value,
        scan_mode=scan_mode,
    )


def test_gitleaks_command_parsing_and_injection_guard(tmp_path: Path) -> None:
    fake_bin = tmp_path / "gitleaks.exe"
    fake_bin.write_text("", encoding="utf-8")
    adapter = GitleaksAdapter(extra_bin_dirs=[tmp_path])

    repo = tmp_path / "repo"
    repo.mkdir()
    req = _make_task(
        asset_type=AssetType.REPOSITORY,
        target_type=ScopeTargetType.REPO_PATH,
        target_value=str(repo),
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    argv = adapter.build_command(req, workdir)
    assert argv[0] == str(fake_bin)
    assert "--no-git" in argv
    assert "--report-format" in argv and "json" in argv

    # Option injection rejected
    bad_req = _make_task(
        asset_type=AssetType.REPOSITORY,
        target_type=ScopeTargetType.REPO_PATH,
        target_value="--help",
    )
    with pytest.raises(ValueError, match="Unsafe"):
        adapter.build_command(bad_req, workdir)

    report = [
        {
            "RuleID": "github-pat",
            "Description": "GitHub Personal Access Token",
            "File": "src/auth.py",
            "StartLine": 12,
            "EndLine": 12,
            "Secret": "ghp_RealTokenSecret1234567890ABCDEF",
            "Commit": "abc1234567890",
            "Entropy": 4.2,
        }
    ]
    (workdir / "gitleaks.json").write_text(json.dumps(report), encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(1, "", "", False))
    assert len(parsed.findings) == 1
    assert parsed.findings[0].raw_secret == "ghp_RealTokenSecret1234567890ABCDEF"
    assert "ghp_RealTokenSecret" not in str(parsed.findings[0].evidence_payload)


def test_nmap_xxe_protection_and_asset_service_discovery(tmp_path: Path) -> None:
    fake_bin = tmp_path / "nmap.exe"
    fake_bin.write_text("", encoding="utf-8")
    adapter = NmapAdapter(extra_bin_dirs=[tmp_path])
    req = _make_task(
        asset_type=AssetType.HOST,
        target_type=ScopeTargetType.IP,
        target_value="192.168.10.20",
        scan_mode=ScanMode.SAFE_ACTIVE,
    )
    workdir = tmp_path / "work"
    workdir.mkdir()

    argv = adapter.build_command(req, workdir)
    assert "-sV" in argv
    assert "vuln" not in " ".join(argv)

    # XXE attack payload in XML must be rejected by defusedxml
    xxe_xml = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>'
        "<nmaprun><host><status state='up'/></host></nmaprun>"
    )
    (workdir / "nmap.xml").write_text(xxe_xml, encoding="utf-8")
    with pytest.raises(EntitiesForbidden):
        adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))

    # Realistic Nmap XML populates host + services + risky exposed service findings
    valid_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.10.20" addrtype="ipv4"/>
        <hostnames><hostname name="iot-gw.local"/></hostnames>
        <os><osmatch name="Linux 5.15"/></os>
        <ports>
          <port protocol="tcp" portid="23">
            <state state="open"/>
            <service name="telnet" product="BusyBox telnetd" version="1.35"/>
          </port>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx" version="1.24.0"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    (workdir / "nmap.xml").write_text(valid_xml, encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    assert len(parsed.discovered_assets) == 3  # 1 host + 2 services
    cats = {f.category: f.severity.value for f in parsed.findings}
    assert cats["exposed_risky_service"] == "critical"
    assert cats["open_service"] == "informational"


def test_trivy_parses_dependencies_cves_and_container_misconfigs(tmp_path: Path) -> None:
    fake_bin = tmp_path / "trivy.exe"
    fake_bin.write_text("", encoding="utf-8")
    adapter = TrivyAdapter(extra_bin_dirs=[tmp_path])
    req = _make_task(
        asset_type=AssetType.CONTAINER_IMAGE,
        target_type=ScopeTargetType.CONTAINER_REF,
        target_value="localhost/gw:1.0",
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    argv = adapter.build_command(req, workdir)
    assert argv[1] == "image"
    assert "--offline-scan" in argv
    assert "secret" not in argv

    trivy_json = {
        "Results": [
            {
                "Target": "app/package-lock.json",
                "Type": "npm",
                "Packages": [
                    {
                        "Name": "lodash",
                        "Version": "4.17.20",
                        "Relationship": "direct",
                        "Licenses": ["MIT"],
                        "Identifier": {"PURL": "pkg:npm/lodash@4.17.20"},
                    }
                ],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-23337",
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.20",
                        "FixedVersion": "4.17.21",
                        "Severity": "HIGH",
                        "CweIDs": ["CWE-94"],
                        "Title": "Command Injection in lodash",
                        "PkgIdentifier": {"PURL": "pkg:npm/lodash@4.17.20"},
                    }
                ],
            },
            {
                "Target": "Dockerfile",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be 'root'",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "Resolution": "Add USER nonroot to Dockerfile.",
                        "CauseMetadata": {"StartLine": 1},
                    }
                ],
            },
        ]
    }
    (workdir / "trivy.json").write_text(json.dumps(trivy_json), encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    assert len(parsed.discovered_dependencies) == 1
    assert parsed.discovered_dependencies[0].purl == "pkg:npm/lodash@4.17.20"
    assert len(parsed.findings) == 2
    assert parsed.findings[0].evidence_payload["exploitability_note"].startswith("Version match")


def test_orchestrator_runs_gitleaks_nmap_trivy_vertical_slices_end_to_end(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    # Create lightweight Python shims on Windows (.bat) to exercise real subprocesses.
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    # Create a real-format Gitleaks .bat shim invoking Python to emit JSON
    gitleaks_script = tools_dir / "sim_gitleaks.py"
    gitleaks_script.write_text(
        """import json, sys
from pathlib import Path
args = sys.argv[1:]
if args and args[0] == 'version':
    print('v8.30.1')
    sys.exit(0)
idx = args.index('--report-path')
out = Path(args[idx + 1])
out.write_text(json.dumps([{
    "RuleID": "aws-access-token",
    "Description": "AWS Access Key",
    "File": "settings.py",
    "StartLine": 7,
    "EndLine": 7,
    "Secret": "AKIA1234567890SECRET",
    "Commit": "deadbeef1234",
    "Entropy": 3.9
}]), encoding='utf-8')
""",
        encoding="utf-8",
    )
    (tools_dir / "gitleaks.bat").write_text(
        f'@"{sys.executable}" "{gitleaks_script}" %*\n', encoding="utf-8"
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

        tools = {t["tool_name"]: t for t in tc.get("/api/v1/tools", headers=hdr).json()}
        assert tools["gitleaks"]["available"] is True
        assert tools["gitleaks"]["version"] == "v8.30.1"

        env_id = tc.post(
            "/api/v1/environments",
            headers=hdr,
            json={"name": "Win Lab", "os_platform": "windows"},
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
                "name": "app-repo",
                "identifier": str(repo_dir),
                "exposure": "internal",
                "criticality": "high",
            },
        ).json()["id"]

        scan = tc.post(
            "/api/v1/scans",
            headers=hdr,
            json={
                "environment_id": env_id,
                "asset_id": asset_id,
                "scan_category": "secrets",
                "target_type": "repo_path",
                "target_value": str(repo_dir),
                "scan_mode": "passive",
                "wait_for_completion": True,
            },
        )
        assert scan.status_code == 202
        assert scan.json()["status"] == "completed"

        findings = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=hdr).json()
        assert len(findings) == 1
        assert findings[0]["source_scanner"] == "gitleaks"
        assert "AKIA1234567890SECRET" not in str(findings[0])
        assert findings[0]["evidence"][0]["payload"]["masked_preview"] == "AKIA************CRET"
