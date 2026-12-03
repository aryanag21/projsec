"""Slice 4.7: Checkov non-container IaC security & compliance adapter (Apache-2.0)."""

from pathlib import Path
from typing import Any

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
    map_severity,
    probe_binary_version,
    read_bounded_json,
    resolve_binary,
    validate_no_option_injection,
)
from shared.contracts.scanner import (
    ParsedScannerResult,
    RawFindingRecord,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode
from shared.schemas.finding import FindingLocation

_IAC_EXTENSIONS = {".tf", ".tfvars", ".bicep"}
_IAC_FILENAMES = {"chart.yaml", "kustomization.yaml", "kustomization.yml"}


def has_non_container_iac(root: Path) -> bool:
    """Detect whether a repository contains Terraform/K8s/Helm/CFN/Bicep manifests."""
    if not root.exists():
        return False
    if root.is_file():
        return root.suffix.lower() in _IAC_EXTENSIONS or root.name.lower() in _IAC_FILENAMES
    for path in root.rglob("*"):
        if path.is_file():
            if path.suffix.lower() in _IAC_EXTENSIONS or path.name.lower() in _IAC_FILENAMES:
                return True
            if path.suffix.lower() in {".yaml", ".yml"} and any(
                part in {"k8s", "kubernetes", "manifests", "helm", "cloudformation", "terraform"}
                for part in path.parts
            ):
                return True
    return False


class CheckovAdapter(ScannerAdapter):
    """Deep IaC policy scanner gated to Terraform, K8s, Helm, CloudFormation, and Bicep."""

    name = "checkov"
    supported_asset_types = frozenset({AssetType.REPOSITORY})
    supported_scan_modes = frozenset(
        {ScanMode.PASSIVE, ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED}
    )
    default_timeout_seconds = 600

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary(self) -> str | None:
        return resolve_binary(["checkov"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="checkov CLI not found in Python venv or PATH.",
                licence_note="Apache 2.0",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["--version"]),
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="Apache 2.0",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("checkov CLI is not installed.")

        target = validate_no_option_injection(request.target_value)
        out_dir = workdir / "checkov_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        return [
            binary,
            "-d",
            target,
            "--framework",
            "terraform",
            "cloudformation",
            "kubernetes",
            "helm",
            "bicep",
            "--skip-framework",
            "dockerfile",
            "-o",
            "json",
            "--output-file-path",
            str(out_dir),
            "--quiet",
            "--compact",
        ]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Checkov IaC scan exceeded timeout.")

        out_dir = workdir / "checkov_out"
        json_file = out_dir / "results_json.json"
        if not json_file.exists():
            # Some checkov versions write directly if given file path or stdout
            candidates = list(out_dir.glob("*.json")) if out_dir.exists() else []
            if candidates:
                json_file = candidates[0]

        if result.exit_code not in (0, 1) and not json_file.exists():
            raise RuntimeError(f"Checkov failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not json_file.exists():
            return ParsedScannerResult(coverage_notes=["Checkov produced no JSON results."])

        raw = read_bounded_json(json_file)
        if not raw:
            return ParsedScannerResult()
        reports: list[dict[str, Any]] = raw if isinstance(raw, list) else [raw]

        findings: list[RawFindingRecord] = []
        for report in reports:
            if not isinstance(report, dict):
                continue
            check_type = str(report.get("check_type") or "iac")
            results_block = report.get("results") or {}
            if not isinstance(results_block, dict):
                continue
            for chk in results_block.get("failed_checks") or []:
                if not isinstance(chk, dict):
                    continue
                check_id = str(chk.get("check_id") or "CKV_UNKNOWN")
                check_name = str(chk.get("check_name") or check_id)
                file_path = str(chk.get("file_path") or "unknown").lstrip("/")
                line_range = chk.get("file_line_range") or [1, 1]
                start_line = int(line_range[0]) if line_range else 1
                end_line = int(line_range[-1]) if len(line_range) > 1 else start_line
                guideline = chk.get("guideline")

                findings.append(
                    RawFindingRecord(
                        title=f"IaC ({check_type}): {check_name}",
                        category="iac_misconfig",
                        severity=map_severity(chk.get("severity")),
                        confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                        confidence_score=0.88,
                        source_scanner=self.name,
                        vuln_identifiers=[check_id],
                        location=FindingLocation(
                            type="file_line",
                            repository=request.target_value,
                            file_path=file_path,
                            line_start=start_line,
                            line_end=end_line,
                        ),
                        evidence_type="config_issue",
                        evidence_summary=f"Checkov {check_id} failed in {file_path}:{start_line}",
                        evidence_payload={
                            "check_id": check_id,
                            "check_type": check_type,
                            "resource": chk.get("resource"),
                            "guideline": guideline,
                        },
                        description=f"{check_name} in {file_path} (lines {start_line}-{end_line}).",
                        remediation=(
                            f"Remediate {check_id} following policy guidance: {guideline}"
                            if guideline
                            else f"Harden IaC resource configuration to satisfy {check_id}."
                        ),
                    )
                )

        return ParsedScannerResult(findings=findings, raw_output_path=str(json_file))
