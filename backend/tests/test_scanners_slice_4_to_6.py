"""Phase 4 Slices 4-6 tests: Semgrep/Opengrep, Nuclei, and OWASP ZAP adapters."""

import json
from pathlib import Path

from scanners.base.adapter import SubprocessResult
from scanners.nuclei.adapter import NucleiAdapter
from scanners.semgrep.adapter import SemgrepAdapter
from scanners.zap.adapter import ZapAdapter
from shared.contracts.scanner import ScanTaskRequest
from shared.schemas.enums import AssetType, SASTProfile, ScanMode, ScopeTargetType


def _task(
    asset_type: AssetType, target: str, mode: ScanMode = ScanMode.SAFE_ACTIVE
) -> ScanTaskRequest:
    return ScanTaskRequest(
        task_id="t-456",
        scan_id="s-456",
        environment_id="env-1",
        asset_id="asset-1",
        asset_type=asset_type,
        target_type=ScopeTargetType.URL
        if target.startswith("http")
        else ScopeTargetType.REPO_PATH,
        target_value=target,
        scan_mode=mode,
    )


def test_semgrep_profile_rules_and_secret_overlap_filtering(tmp_path: Path) -> None:
    rules_dir = tmp_path / "open_rules"
    rules_dir.mkdir()
    fake_bin = tmp_path / "opengrep.exe"
    fake_bin.write_text("", encoding="utf-8")

    adapter = SemgrepAdapter(
        sast_profile=SASTProfile.OPENGREP_OPEN_RULES,
        rules_dir=rules_dir,
        extra_bin_dirs=[tmp_path],
    )
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    workdir = tmp_path / "work"
    workdir.mkdir()

    req = _task(AssetType.REPOSITORY, str(repo_dir), mode=ScanMode.PASSIVE)
    argv = adapter.build_command(req, workdir)
    assert argv[0] == str(fake_bin)
    assert "--metrics=off" in argv

    sast_json = {
        "errors": [{"message": "Skipped minified bundle"}],
        "results": [
            {
                "check_id": "python.lang.security.audit.sqli",
                "path": "app/db.py",
                "start": {"line": 25},
                "end": {"line": 27},
                "extra": {
                    "message": "Formatted SQL string query",
                    "severity": "ERROR",
                    "lines": "cur.execute(f'SELECT * FROM u WHERE id={uid}')",
                    "metadata": {"category": "security", "cwe": ["CWE-89: SQL Injection"]},
                },
            },
            {
                "check_id": "generic.secrets.api-key",
                "path": "app/cfg.py",
                "start": {"line": 4},
                "extra": {"severity": "WARNING", "metadata": {"category": "secrets"}},
            },
        ],
    }
    (workdir / "semgrep.json").write_text(json.dumps(sast_json), encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    # Secret rule skipped so Gitleaks remains non-duplicated secret source
    assert len(parsed.findings) == 1
    assert parsed.findings[0].vuln_identifiers == ["CWE-89"]
    assert parsed.findings[0].severity.value == "high"
    assert len(parsed.coverage_notes) == 1


def test_nuclei_safe_tags_and_jsonl_parsing(tmp_path: Path) -> None:
    fake_bin = tmp_path / "nuclei.exe"
    fake_bin.write_text("", encoding="utf-8")
    adapter = NucleiAdapter(extra_bin_dirs=[tmp_path])
    workdir = tmp_path / "work"
    workdir.mkdir()

    req = _task(AssetType.API_ENDPOINT, "https://api.local:8443", mode=ScanMode.SAFE_ACTIVE)
    argv = adapter.build_command(req, workdir)
    assert "-no-interactsh" in argv
    assert "dos,fuzz,intrusive" in argv

    jsonl_lines = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "weak-cipher-suites",
                    "host": "api.local",
                    "port": "8443",
                    "matched-at": "https://api.local:8443",
                    "info": {
                        "name": "TLS 1.0 Enabled",
                        "severity": "medium",
                        "tags": ["ssl", "tls"],
                        "classification": {"cwe-id": ["CWE-326"]},
                    },
                }
            ),
            json.dumps(
                {
                    "template-id": "CVE-2024-9999",
                    "host": "api.local",
                    "port": "8443",
                    "matched-at": "https://api.local:8443/actuator/env",
                    "info": {
                        "name": "Exposed Actuator Endpoint",
                        "severity": "high",
                        "tags": ["exposure"],
                        "classification": {"cve-id": ["CVE-2024-9999"]},
                    },
                }
            ),
        ]
    )
    (workdir / "nuclei.jsonl").write_text(jsonl_lines, encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    assert len(parsed.findings) == 2
    assert parsed.findings[0].category == "tls_weakness"
    assert parsed.findings[1].vuln_identifiers == ["CVE-2024-9999"]


def test_zap_automation_yaml_scope_and_traditional_json_parsing(tmp_path: Path) -> None:
    fake_bin = tmp_path / "zap.bat"
    fake_bin.write_text("", encoding="utf-8")
    adapter = ZapAdapter(extra_bin_dirs=[tmp_path])
    workdir = tmp_path / "work"
    workdir.mkdir()

    req = _task(AssetType.APPLICATION, "https://app.local:8443", mode=ScanMode.SAFE_ACTIVE)
    req.options["openapi_spec"] = str(tmp_path / "openapi.yaml")
    argv = adapter.build_command(req, workdir)
    assert "-autorun" in argv

    plan = (workdir / "zap_plan.yaml").read_text(encoding="utf-8")
    assert "includePaths:" in plan
    assert "https://app.local:8443.*" in plan
    assert "defaultStrength: LOW" in plan
    assert "type: openapi" in plan

    report_dir = workdir / "report"
    report_dir.mkdir(exist_ok=True)
    zap_json = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "40018",
                        "name": "SQL Injection",
                        "riskcode": "3",
                        "confidence": "3",
                        "cweid": "89",
                        "desc": "<p>SQL injection possible.</p>",
                        "solution": "<p>Use prepared statements.</p>",
                        "instances": [
                            {
                                "uri": "https://app.local:8443/api/items?id=1",
                                "method": "GET",
                                "param": "id",
                                "evidence": "SQLite syntax error",
                            }
                        ],
                    }
                ]
            }
        ]
    }
    (report_dir / "zap_report.json").write_text(json.dumps(zap_json), encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    assert len(parsed.findings) == 1
    f = parsed.findings[0]
    assert f.severity.value == "high"
    assert f.confidence_tier.value == "confirmed"
    assert f.location.param_name == "id"
    assert f.vuln_identifiers == ["CWE-89"]
