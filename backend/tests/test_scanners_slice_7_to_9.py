"""Phase 4 Slices 7-9 tests: Checkov, Zeek, Binwalk/EMBA, and Syft adapters."""

import json
import os
from pathlib import Path

import pytest

from scanners.base.adapter import SubprocessResult
from scanners.checkov.adapter import CheckovAdapter, has_non_container_iac
from scanners.firmware.adapter import BinwalkAdapter, EmbaAdapter, validate_extracted_tree
from scanners.trivy.syft_adapter import SyftAdapter
from scanners.zeek.adapter import ZeekAdapter
from shared.contracts.scanner import ScanTaskRequest
from shared.schemas.enums import AssetType, ScanMode, ScopeTargetType


def _req(asset_type: AssetType, target_type: ScopeTargetType, target: str) -> ScanTaskRequest:
    return ScanTaskRequest(
        task_id="t-789",
        scan_id="s-789",
        environment_id="env-1",
        asset_id="asset-1",
        asset_type=asset_type,
        target_type=target_type,
        target_value=target,
        scan_mode=ScanMode.PASSIVE,
    )


def test_checkov_iac_gating_and_json_parsing(tmp_path: Path) -> None:
    plain_repo = tmp_path / "plain"
    plain_repo.mkdir()
    (plain_repo / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    assert has_non_container_iac(plain_repo) is False

    tf_repo = tmp_path / "tf"
    tf_repo.mkdir()
    (tf_repo / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    assert has_non_container_iac(tf_repo) is True

    fake_bin = tmp_path / "checkov.exe"
    fake_bin.write_text("", encoding="utf-8")
    adapter = CheckovAdapter(extra_bin_dirs=[tmp_path])
    workdir = tmp_path / "work"
    workdir.mkdir()
    req = _req(AssetType.REPOSITORY, ScopeTargetType.REPO_PATH, str(tf_repo))
    argv = adapter.build_command(req, workdir)
    assert "--skip-framework" in argv and "dockerfile" in argv

    out_dir = workdir / "checkov_out"
    out_dir.mkdir(exist_ok=True)
    report = {
        "check_type": "terraform",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_19",
                    "check_name": "Ensure all data stored in the S3 bucket is securely encrypted",
                    "file_path": "/main.tf",
                    "file_line_range": [1, 5],
                    "resource": "aws_s3_bucket.b",
                    "severity": "HIGH",
                    "guideline": "https://docs.example/CKV_AWS_19",
                }
            ]
        },
    }
    (out_dir / "results_json.json").write_text(json.dumps(report), encoding="utf-8")
    parsed = adapter.parse_output(req, workdir, SubprocessResult(1, "", "", False))
    assert len(parsed.findings) == 1
    assert parsed.findings[0].vuln_identifiers == ["CKV_AWS_19"]
    assert parsed.findings[0].severity.value == "high"


def test_zeek_windows_availability_and_json_log_parsing(tmp_path: Path) -> None:
    # Without Linux worker on Windows, availability degrades honestly
    adapter_no_worker = ZeekAdapter()
    health = adapter_no_worker.check_availability()
    if os.name == "nt":
        assert health.available is False
        assert "Linux Analysis Worker" in health.details

    adapter_worker = ZeekAdapter(linux_worker_url="https://192.168.1.50:9443")
    if os.name == "nt":
        assert adapter_worker.check_availability().available is True
        assert adapter_worker.check_availability().execution_mode == "linux_worker"

    workdir = tmp_path / "zeek_logs"
    workdir.mkdir()
    (workdir / "conn.log").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": 1700000000.0,
                        "id.orig_h": "192.168.1.10",
                        "id.resp_h": "192.168.1.25",
                        "id.resp_p": 23,
                        "proto": "tcp",
                        "service": "telnet",
                    }
                ),
                json.dumps(
                    {
                        "ts": 1700000001.0,
                        "id.orig_h": "192.168.1.10",
                        "id.resp_h": "93.184.216.34",
                        "id.resp_p": 443,
                        "proto": "tcp",
                        "service": "ssl",
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    (workdir / "http.log").write_text(
        json.dumps(
            {
                "ts": 1700000002.0,
                "id.orig_h": "192.168.1.10",
                "id.resp_h": "192.168.1.30",
                "id.resp_p": 80,
                "method": "POST",
                "host": "iot.local",
                "uri": "/login",
                "username": "admin",
                "password": "CleartextWirePassword123",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (workdir / "ssl.log").write_text(
        json.dumps(
            {
                "id.orig_h": "192.168.1.10",
                "id.resp_h": "192.168.1.31",
                "id.resp_p": 8443,
                "version": "TLSv10",
                "validation_status": "self signed certificate",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    req = _req(AssetType.NETWORK_ZONE, ScopeTargetType.CIDR, "192.168.1.0/24")
    parsed = adapter_worker.parse_output(req, workdir, SubprocessResult(0, "", "", False))
    cats = {f.category for f in parsed.findings}
    assert {
        "plaintext_traffic",
        "external_communication",
        "traffic_credential_leakage",
        "tls_weakness",
    }.issubset(cats)
    cred_finding = next(f for f in parsed.findings if f.category == "traffic_credential_leakage")
    assert cred_finding.raw_secret == "CleartextWirePassword123"


def test_firmware_binwalk_extraction_safety_emba_csv_and_syft(tmp_path: Path) -> None:
    # 1. Symlink escape detection in extracted firmware tree
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    (extract_dir / "ok.conf").write_text("port=80\n", encoding="utf-8")
    count, size = validate_extracted_tree(extract_dir)
    assert count == 1 and size > 0

    outside = tmp_path / "host_secret.txt"
    outside.write_text("sensitive", encoding="utf-8")
    evil_link = extract_dir / "escape"
    try:
        evil_link.symlink_to(outside)
    except OSError:
        # Unprivileged Windows accounts without Developer Mode cannot create symlinks;
        # still test relative symlink escape validation via mock or skip only symlink test.
        evil_link = None
    if evil_link is not None and evil_link.is_symlink():
        with pytest.raises(ValueError, match="Symlink escape"):
            validate_extracted_tree(extract_dir)

    # 2. Binwalk JSON parsing
    fw_file = tmp_path / "router.bin"
    fw_file.write_bytes(b"\x00" * 64)
    bw = BinwalkAdapter(extra_bin_dirs=[tmp_path])
    bw_work = tmp_path / "bw_work"
    bw_work.mkdir()
    (bw_work / "binwalk.json").write_text(
        json.dumps([{"description": "Squashfs filesystem", "offset": 1024}]),
        encoding="utf-8",
    )
    bw_req = _req(AssetType.FIRMWARE_IMAGE, ScopeTargetType.FIRMWARE_HASH, str(fw_file))
    bw_parsed = bw.parse_output(bw_req, bw_work, SubprocessResult(0, "", "", False))
    assert len(bw_parsed.findings) == 1

    # 3. EMBA CSV logs parsing
    emba = EmbaAdapter(linux_worker_url="https://192.168.1.50:9443")
    emba_work = tmp_path / "emba_work"
    csv_dir = emba_work / "emba_logs" / "csv_logs"
    csv_dir.mkdir(parents=True)
    (csv_dir / "f20_vul_aggregator.csv").write_text(
        "BINARY;VERSION;CVE;CVSS\ndropbear;2019.78;CVE-2020-36254;7.8\n",
        encoding="utf-8",
    )
    (csv_dir / "s107_deep_password_search.csv").write_text(
        "TITLE;FILE;SEVERITY;SECRET\nHardcoded Root Hash;/etc/shadow;critical;root:$1$xyz\n",
        encoding="utf-8",
    )
    emba_parsed = emba.parse_output(bw_req, emba_work, SubprocessResult(0, "", "", False))
    assert len(emba_parsed.findings) == 2
    assert emba_parsed.findings[0].vuln_identifiers == ["CVE-2020-36254"]
    assert emba_parsed.findings[1].raw_secret == "root:$1$xyz"

    # 4. Syft CycloneDX parsing
    syft = SyftAdapter(extra_bin_dirs=[tmp_path])
    syft_work = tmp_path / "syft_work"
    syft_work.mkdir()
    (syft_work / "syft.cdx.json").write_text(
        json.dumps(
            {
                "components": [
                    {
                        "name": "openssl",
                        "version": "1.1.1k",
                        "type": "library",
                        "purl": "pkg:generic/openssl@1.1.1k",
                        "licenses": [{"license": {"id": "OpenSSL"}}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    syft_parsed = syft.parse_output(bw_req, syft_work, SubprocessResult(0, "", "", False))
    assert len(syft_parsed.discovered_dependencies) == 1
    assert syft_parsed.discovered_dependencies[0].license == "OpenSSL"
