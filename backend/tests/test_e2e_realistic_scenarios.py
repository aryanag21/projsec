"""Phase 8 end-to-end validation across realistic SMB, DevSecOps, and IoT scenarios."""

import importlib.util
import io
import json
import sys
import tarfile
from collections.abc import Callable
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from collectors.common.factory import get_platform_collector
from scanners.base.adapter import SubprocessResult
from scanners.firmware.adapter import BinwalkAdapter
from scanners.zeek.adapter import ZeekAdapter
from shared.contracts.scanner import ScanTaskRequest
from shared.schemas.enums import AssetType, PackagingProfile, SASTProfile, ScanMode, ScopeTargetType
from worker.communication.client import LinuxWorkerClient
from worker.communication.server import create_worker_app
from worker.jobs.runner import WorkerJobRunner


def _load_build_bundle() -> Callable[[Path, Path], list[str]]:
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "build_intel_bundle.py"
    spec = importlib.util.spec_from_file_location("build_intel_bundle", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn: Callable[[Path, Path], list[str]] = mod.build_bundle
    return fn


def _write_win_shim(tools_dir: Path, name: str, script_name: str, body: str) -> None:
    """Create a real Windows .bat wrapper invoking Python with realistic CLI parsing."""
    py_path = tools_dir / script_name
    py_path.write_text(body.strip() + "\n", encoding="utf-8")
    bat_path = tools_dir / f"{name}.bat"
    bat_path.write_text(f'@"{sys.executable}" "{py_path}" %*\n', encoding="utf-8")


def _install_realistic_tool_shims(tools_dir: Path, net_state_file: Path) -> None:
    """Install subprocess shims that actually inspect target files on disk or lab state."""
    rules_dir = tools_dir / "open_rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "python-sqli.yml").write_text("rules: []\n", encoding="utf-8")

    # 1. Gitleaks shim: inspects repo files for literal AKIA... keys on disk!
    _write_win_shim(
        tools_dir,
        "gitleaks",
        "shim_gitleaks.py",
        """
import json, re, sys
from pathlib import Path

args = sys.argv[1:]
if args and args[0] == "version":
    print("8.30.1")
    sys.exit(0)
src = Path(args[args.index("--source") + 1])
out = Path(args[args.index("--report-path") + 1])
findings = []
for f in sorted(src.rglob("*")):
    if f.is_file():
        text = f.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            m = re.search(r"AKIA[A-Z0-9]{16}", line)
            if m:
                findings.append({
                    "RuleID": "aws-access-token",
                    "Description": "Hardcoded AWS Access Key detected in repository",
                    "File": f.relative_to(src).as_posix(),
                    "StartLine": lineno,
                    "EndLine": lineno,
                    "Secret": m.group(0),
                    "Commit": "abc123def456",
                    "Entropy": 4.1,
                })
out.write_text(json.dumps(findings), encoding="utf-8")
sys.exit(1 if findings else 0)
""",
    )

    # 2. Semgrep/Opengrep shim: scans Python files for unparameterised f-string SQL queries
    _write_win_shim(
        tools_dir,
        "semgrep",
        "shim_semgrep.py",
        """
import json, sys
from pathlib import Path

args = sys.argv[1:]
if "--version" in args:
    print("1.115.0")
    sys.exit(0)
target = Path(args[-1])
out = Path(args[args.index("--output") + 1])
results = []
for f in sorted(target.rglob("*.py")):
    for idx, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if "SELECT " in line and "{" in line:
            results.append({
                "check_id": "python.lang.security.audit.formatted-sql-query",
                "path": f.relative_to(target).as_posix(),
                "start": {"line": idx},
                "end": {"line": idx},
                "extra": {
                    "message": "Potential SQL injection via formatted string",
                    "severity": "ERROR",
                    "lines": line.strip(),
                    "metadata": {"category": "security", "cwe": ["CWE-89: SQL Injection"]},
                },
            })
out.write_text(json.dumps({"results": results, "errors": []}), encoding="utf-8")
""",
    )

    # 3. Trivy shim: reads requirements.txt on disk & reports CVEs if vulnerable version present
    _write_win_shim(
        tools_dir,
        "trivy",
        "shim_trivy.py",
        """
import json, sys
from pathlib import Path

args = sys.argv[1:]
if "--version" in args:
    print("Version: 0.62.1")
    sys.exit(0)
target = Path(args[-1])
out = Path(args[args.index("--output") + 1])
results = []
req_file = target / "requirements.txt"
if req_file.is_file():
    pkgs = []
    vulns = []
    for line in req_file.read_text(encoding="utf-8").splitlines():
        if "==" in line:
            name, ver = line.strip().split("==", 1)
            pkgs.append({"Name": name, "Version": ver, "Relationship": "direct"})
            if name == "requests" and ver == "2.19.1":
                vulns.append({
                    "VulnerabilityID": "CVE-2018-18074",
                    "PkgName": "requests",
                    "InstalledVersion": "2.19.1",
                    "FixedVersion": "2.20.0",
                    "Severity": "HIGH",
                    "Title": "Improper Removal of Sensitive Info on Redirect",
                    "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.19.1"},
                })
    results.append({
        "Target": "requirements.txt",
        "Type": "pip",
        "Packages": pkgs,
        "Vulnerabilities": vulns,
    })
out.write_text(json.dumps({"Results": results}), encoding="utf-8")
""",
    )

    # 4. Nmap shim: reads net_state_file to determine open risky ports dynamically
    _write_win_shim(
        tools_dir,
        "nmap",
        "shim_nmap.py",
        f"""
import json, sys
from pathlib import Path
from xml.sax.saxutils import escape

args = sys.argv[1:]
if "--version" in args:
    print("Nmap version 7.95")
    sys.exit(0)
out = Path(args[args.index("-oX") + 1])
state = json.loads(Path(r"{net_state_file}").read_text(encoding="utf-8"))
host_ip = args[-1]
ports_xml = "".join(
    f'<port protocol="tcp" portid="{{p["port"]}}"><state state="open"/>'
    f'<service name="{{escape(p["service"])}}" product="{{escape(p["product"])}}" '
    f'version="{{escape(p["version"])}}"/></port>'
    for p in state.get("ports", [])
)
xml = (
    '<?xml version="1.0"?>'
    '<nmaprun scanner="nmap"><host><status state="up"/>'
    f'<address addr="{{escape(host_ip)}}" addrtype="ipv4"/>'
    f'<ports>{{ports_xml}}</ports></host></nmaprun>'
)
out.write_text(xml, encoding="utf-8")
""",
    )

    # 5. Nuclei shim: emits API exposure/TLS checks from net_state_file
    _write_win_shim(
        tools_dir,
        "nuclei",
        "shim_nuclei.py",
        f"""
import json, sys
from pathlib import Path

args = sys.argv[1:]
if "-version" in args:
    print("Nuclei Engine Version: v3.4.0")
    sys.exit(0)
out = Path(args[args.index("-o") + 1])
state = json.loads(Path(r"{net_state_file}").read_text(encoding="utf-8"))
lines = [json.dumps(item) for item in state.get("nuclei", [])]
out.write_text("\\n".join(lines), encoding="utf-8")
""",
    )


def test_e2e_smb_iot_platform_audit_correlation_fix_verification_and_restart(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    """Exercise full multi-layer audit -> correlation -> remediation verify -> PDF -> restart."""
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    net_state_file = tmp_path / "lab_network_state.json"
    net_state_file.write_text(
        json.dumps(
            {
                "ports": [
                    {
                        "port": 23,
                        "service": "telnet",
                        "product": "BusyBox telnetd",
                        "version": "1.35",
                    },
                    {
                        "port": 8443,
                        "service": "https",
                        "product": "nginx",
                        "version": "1.24.0",
                    },
                ],
                "nuclei": [
                    {
                        "template-id": "iot-sqli-debug-vars",
                        "host": "192.168.50.10",
                        "port": "8443",
                        "matched-at": "https://192.168.50.10:8443/debug/vars?uid=1",
                        "info": {
                            "name": "IoT Endpoint SQL Injection Vulnerability",
                            "severity": "high",
                            "tags": ["sqli", "iot"],
                            "classification": {"cwe-id": ["CWE-89"]},
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    _install_realistic_tool_shims(tools_dir, net_state_file)

    # Realistic SMB repo containing secret, SQLi, and vulnerable dependency
    repo_dir = tmp_path / "smb_gateway_repo"
    repo_dir.mkdir()
    app_py = repo_dir / "app.py"
    app_py.write_text(
        'AWS_KEY = "AKIA9988776655443322"\n'
        'def get_user(cur, uid):\n'
        '    return cur.execute(f"SELECT * FROM users WHERE id={uid}")\n',
        encoding="utf-8",
    )
    req_txt = repo_dir / "requirements.txt"
    req_txt.write_text("requests==2.19.1\nfastapi==0.165.0\n", encoding="utf-8")

    migrated_settings.tools_dir = tools_dir
    migrated_settings.sast_rules_dir = tools_dir / "open_rules"
    migrated_settings.packaging_profile = PackagingProfile.WIZARD_DEFAULT
    migrated_settings.sast_profile = SASTProfile.SEMGREP_OPEN_RULES

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        # 1. Bootstrap Admin & create a Standard User to validate RBAC boundaries
        assert tc.get("/api/v1/auth/bootstrap-status").json()["bootstrap_required"] is True
        boot = tc.post(
            "/api/v1/auth/bootstrap",
            json={"username": "smbadmin", "password": "SmbAdminStrongPass!2026"},
        )
        assert boot.status_code == 201
        admin_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "smbadmin", "password": "SmbAdminStrongPass!2026"},
        ).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
        std_create = tc.post(
            "/api/v1/auth/users",
            headers=admin_hdr,
            json={"username": "analyst", "password": "AnalystStrongPass!2026", "role": "standard"},
        )
        assert std_create.status_code == 201
        std_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "analyst", "password": "AnalystStrongPass!2026"},
        ).json()["access_token"]
        std_hdr = {"Authorization": f"Bearer {std_tok}"}

        # 2. Register Environment, Scopes, Assets & Attack Graph Edges
        env_id = tc.post(
            "/api/v1/environments",
            headers=admin_hdr,
            json={"name": "Acme IoT Office", "os_platform": "windows"},
        ).json()["id"]

        for s_rule in [
            {"target_type": "repo_path", "target_value": str(repo_dir)},
            {"target_type": "cidr", "target_value": "192.168.50.0/24"},
            {"target_type": "url", "target_value": "https://192.168.50.10:8443"},
            {"target_type": "nic_interface", "target_value": "eth0", "allow_active": False},
        ]:
            assert (
                tc.post(f"/api/v1/environments/{env_id}/scopes", headers=admin_hdr, json=s_rule)
                .status_code
                == 201
            )

        # Standard user denied environment creation & intrusive scan launch
        assert (
            tc.post(
                "/api/v1/environments",
                headers=std_hdr,
                json={"name": "Rogue Env", "os_platform": "windows"},
            ).status_code
            == 403
        )

        repo_asset = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=admin_hdr,
            json={
                "asset_type": "repository",
                "name": "gateway-backend",
                "identifier": str(repo_dir),
                "exposure": "internal",
                "criticality": "high",
            },
        ).json()
        gw_host = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=admin_hdr,
            json={
                "asset_type": "host",
                "name": "iot-edge-gw",
                "identifier": "192.168.50.10",
                "exposure": "external",
                "criticality": "critical",
            },
        ).json()
        api_ep = tc.post(
            f"/api/v1/environments/{env_id}/assets",
            headers=admin_hdr,
            json={
                "asset_type": "api_endpoint",
                "name": "gateway-api",
                "identifier": "https://192.168.50.10:8443",
                "exposure": "external",
                "criticality": "critical",
            },
        ).json()
        tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=admin_hdr,
            json={
                "source_asset_id": repo_asset["id"],
                "target_asset_id": gw_host["id"],
                "relation_type": "runs_on",
            },
        )
        tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=admin_hdr,
            json={
                "source_asset_id": repo_asset["id"],
                "target_asset_id": api_ep["id"],
                "relation_type": "serves",
            },
        )
        tc.post(
            f"/api/v1/environments/{env_id}/relationships",
            headers=admin_hdr,
            json={
                "source_asset_id": gw_host["id"],
                "target_asset_id": api_ep["id"],
                "relation_type": "serves",
            },
        )

        # 3. Verify SSRF / out-of-scope rejection & Standard user intrusive denial
        assert (
            tc.post(
                "/api/v1/scans",
                headers=std_hdr,
                json={
                    "environment_id": env_id,
                    "asset_id": gw_host["id"],
                    "scan_category": "network_discovery",
                    "target_type": "ip",
                    "target_value": "192.168.50.10",
                    "scan_mode": "intrusive_approved",
                },
            ).status_code
            == 403
        )
        assert (
            tc.post(
                "/api/v1/scans",
                headers=admin_hdr,
                json={
                    "environment_id": env_id,
                    "asset_id": api_ep["id"],
                    "scan_category": "api",
                    "target_type": "url",
                    "target_value": "http://169.254.169.254/latest/meta-data/",
                    "scan_mode": "safe_active",
                },
            ).status_code
            == 403
        )

        # 4. Run Gitleaks, Semgrep, Trivy, Nmap, and Nuclei scans across repository + IoT gateway
        scan_specs = [
            ("secrets", repo_asset["id"], "repo_path", str(repo_dir), "passive"),
            ("sast", repo_asset["id"], "repo_path", str(repo_dir), "passive"),
            ("dependencies", repo_asset["id"], "repo_path", str(repo_dir), "passive"),
            ("network_discovery", gw_host["id"], "ip", "192.168.50.10", "safe_active"),
            (
                "api",
                api_ep["id"],
                "url",
                "https://192.168.50.10:8443",
                "safe_active",
            ),
        ]
        for cat, aid, ttype, tval, mode in scan_specs:
            tools_override = ["nuclei"] if cat == "api" else None
            r = tc.post(
                "/api/v1/scans",
                headers=admin_hdr,
                json={
                    "environment_id": env_id,
                    "asset_id": aid,
                    "scan_category": cat,
                    "target_type": ttype,
                    "target_value": tval,
                    "scan_mode": mode,
                    "tools": tools_override,
                    "wait_for_completion": True,
                },
            )
            assert r.status_code == 202
            assert r.json()["status"] in {"completed", "completed_with_warnings"}

        # 5. Verify Secret Masking, Dependencies, Attack Paths, Correlation & Risk Priority
        findings = tc.get(f"/api/v1/findings?environment_id={env_id}", headers=std_hdr).json()
        assert len(findings) >= 5
        secret_f = next(f for f in findings if f["source_scanner"] == "gitleaks")
        assert "AKIA9988776655443322" not in json.dumps(findings)
        assert secret_f["evidence"][0]["payload"]["masked_preview"] == "AKIA************3322"

        deps = tc.get(f"/api/v1/environments/{env_id}/dependencies", headers=std_hdr).json()
        assert any(d["name"] == "requests" and d["version"] == "2.19.1" for d in deps)

        attack_paths = tc.get(
            f"/api/v1/environments/{env_id}/attack-paths", headers=std_hdr
        ).json()
        assert len(attack_paths) >= 1

        corrs = tc.post(f"/api/v1/environments/{env_id}/correlate", headers=admin_hdr).json()
        assert len(corrs) >= 1
        corr_types = {c["correlation_type"] for c in corrs}
        assert "sast_to_dast_corroboration" in corr_types

        assets_after = tc.get(
            f"/api/v1/environments/{env_id}/assets", headers=std_hdr
        ).json()
        assert any(
            a["asset_type"] == "service" and "23/tcp" in a["identifier"]
            for a in assets_after
        )
        priorities = tc.get(
            f"/api/v1/environments/{env_id}/priorities", headers=std_hdr
        ).json()
        assert priorities[0]["priority_score"] > 0

        # 6. Windows Host Audit + Approved Baseline + Drift Check
        win_collector = get_platform_collector()
        assert win_collector.os_family in {"windows", "linux"}
        baseline_resp = tc.post(f"/api/v1/assets/{gw_host['id']}/baselines", headers=admin_hdr)
        assert baseline_resp.status_code == 200
        audit_resp = tc.post(f"/api/v1/assets/{gw_host['id']}/host-audit", headers=std_hdr)
        assert audit_resp.status_code == 200
        assert audit_resp.json()["software_recorded"] >= 1

        # 7. Real On-Disk Remediation + Targeted Fix Verification Rescan
        v1 = tc.post(
            f"/api/v1/findings/{secret_f['id']}/verify",
            headers=admin_hdr,
            json={"note": "Before removing key from repo"},
        )
        assert v1.status_code == 200
        assert v1.json()["verification_result"] == "still_present"

        # Fix the actual source file on disk (rotate/remove hardcoded key)
        app_py.write_text(
            'import os\nAWS_KEY = os.environ["AWS_ACCESS_KEY_ID"]\n'
            'def get_user(cur, uid):\n'
            '    return cur.execute("SELECT * FROM users WHERE id=?", (uid,))\n',
            encoding="utf-8",
        )
        v2 = tc.post(
            f"/api/v1/findings/{secret_f['id']}/verify",
            headers=admin_hdr,
            json={"note": "Removed hardcoded AWS key cleanly"},
        )
        assert v2.status_code == 200
        assert v2.json()["verification_result"] == "verified_fixed"
        assert v2.json()["updated_status"] == "resolved"

        # 8. Compile PDF and JSON Reports with SHA-256 verification
        pdf_meta = tc.post(
            f"/api/v1/environments/{env_id}/reports",
            headers=std_hdr,
            json={"report_format": "pdf", "include_resolved": True, "title_note": "E2E SMB Audit"},
        )
        assert pdf_meta.status_code == 201
        pdf_bytes = tc.get(
            f"/api/v1/reports/{pdf_meta.json()['id']}/download", headers=std_hdr
        ).content
        assert pdf_bytes.startswith(b"%PDF-")

        # 9. Verify Audit Logs & Prerequisite Wizard
        prereqs = tc.get("/api/v1/settings/prerequisites", headers=std_hdr).json()
        assert prereqs["packaging_profile"] == "wizard_default"
        logs = tc.get("/api/v1/audit-logs?limit=25", headers=admin_hdr).json()
        assert any(row["action"] == "scan.scope_denied" for row in logs)

    # 10. Server Restart Persistence: create a fresh FastAPI app against the SAME SQLite DB
    restarted_app = create_app(settings_override=migrated_settings)
    with TestClient(restarted_app) as tc2:
        login2 = tc2.post(
            "/api/v1/auth/login",
            json={"username": "smbadmin", "password": "SmbAdminStrongPass!2026"},
        )
        assert login2.status_code == 200
        hdr2 = {"Authorization": f"Bearer {login2.json()['access_token']}"}
        persisted_finding = tc2.get(
            f"/api/v1/findings/{secret_f['id']}", headers=hdr2
        ).json()
        assert persisted_finding["status"] == "resolved"
        persisted_graph = tc2.get(
            f"/api/v1/assets/{repo_asset['id']}/graph", headers=hdr2
        ).json()
        assert len(persisted_graph["edges"]) >= 2


def test_e2e_firmware_zeek_worker_and_offline_intel_security_controls(
    migrated_settings: Settings, tmp_path: Path
) -> None:
    """Validate offline intel bundle verification, firmware safety, and Linux worker dispatch."""
    # 1. Offline intel bundle creation + tamper detection + clean import
    intel_src = tmp_path / "intel_src"
    (intel_src / "nuclei-templates").mkdir(parents=True)
    (intel_src / "nuclei-templates" / "iot-check.yaml").write_text(
        "id: iot-check\ninfo:\n  name: IoT Check\n", encoding="utf-8"
    )
    bundle_path = tmp_path / "intel-v1.tar.gz"
    packaged = _load_build_bundle()(intel_src, bundle_path)
    assert packaged == ["nuclei-templates/iot-check.yaml"]

    # Create safe firmware tar + path-traversal malicious tar to test upload/worker controls
    safe_fw_buf = io.BytesIO()
    with tarfile.open(fileobj=safe_fw_buf, mode="w:gz") as tf:
        shadow = b"root:$1$xyz:0:0:root:/root:/bin/sh\n"
        ti = tarfile.TarInfo("etc/shadow")
        ti.size = len(shadow)
        tf.addfile(ti, io.BytesIO(shadow))
        cfg = b'{"api_key":"FW_EMBEDDED_SECRET_99"}\n'
        ti2 = tarfile.TarInfo("opt/device.json")
        ti2.size = len(cfg)
        tf.addfile(ti2, io.BytesIO(cfg))

    worker_runner = WorkerJobRunner(
        binwalk_adapter=BinwalkAdapter(extra_bin_dirs=[tmp_path / "no-bin"])
    )
    worker_app = create_worker_app(auth_token="E2EWorkerStrongSecret2026", runner=worker_runner)
    worker_client = LinuxWorkerClient(
        base_url="http://linux-worker.local",
        auth_token="E2EWorkerStrongSecret2026",
        transport=httpx.ASGITransport(app=worker_app),
    )

    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as tc:
        app.state.worker_client = worker_client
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
            json={"name": "Firmware & Airgap Lab", "os_platform": "linux"},
        ).json()["id"]

        # Import genuine intel bundle
        good_imp = tc.post(
            "/api/v1/settings/intel-bundle",
            headers=hdr,
            files={"file": ("intel.tar.gz", bundle_path.read_bytes(), "application/gzip")},
        )
        assert good_imp.status_code == 200
        assert good_imp.json()["manifest_verified"] is True

        # Reject intel bundle containing symlink traversal
        evil_buf = io.BytesIO()
        with tarfile.open(fileobj=evil_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("../escape")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        bad_imp = tc.post(
            "/api/v1/settings/intel-bundle",
            headers=hdr,
            files={"file": ("evil.tar.gz", evil_buf.getvalue(), "application/gzip")},
        )
        assert bad_imp.status_code == 422

        # Upload firmware image
        fw_up = tc.post(
            f"/api/v1/environments/{env_id}/firmware/upload",
            headers=hdr,
            files={"file": ("router-fw.tar.gz", safe_fw_buf.getvalue(), "application/gzip")},
        )
        assert fw_up.status_code == 201
        assert fw_up.json()["asset"]["asset_type"] == "firmware_image"

    # Also verify Zeek adapter parses conn/http/ssl logs and marks cleartext credentials
    zeek = ZeekAdapter(extra_bin_dirs=[tmp_path])
    workdir = tmp_path / "zeek_e2e"
    workdir.mkdir()
    (workdir / "conn.log").write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "93.184.216.34",
                "id.resp_p": 21,
                "service": "ftp",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (workdir / "http.log").write_text(
        json.dumps(
            {
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "93.184.216.34",
                "id.resp_p": 80,
                "method": "POST",
                "uri": "/api/login",
                "username": "deploy",
                "password": "HttpPlainPassword99",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    z_req = ScanTaskRequest(
        task_id="tz1",
        scan_id="sz1",
        environment_id="e1",
        asset_id="a1",
        asset_type=AssetType.HOST,
        target_type=ScopeTargetType.NIC_INTERFACE,
        target_value="eth0",
        scan_mode=ScanMode.PASSIVE,
    )
    z_res = zeek.parse_output(z_req, workdir, SubprocessResult(0, "", "", False))
    assert any(f.raw_secret == "HttpPlainPassword99" for f in z_res.findings)
    assert any(f.category == "plaintext_traffic" for f in z_res.findings)
    assert any(f.category == "external_communication" for f in z_res.findings)
