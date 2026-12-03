"""Slice 4.1: Gitleaks secret-detection ScannerAdapter."""

from pathlib import Path

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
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
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode, Severity
from shared.schemas.finding import FindingLocation


class GitleaksAdapter(ScannerAdapter):
    """Dedicated credential & secret scanner using Gitleaks JSON output."""

    name = "gitleaks"
    supported_asset_types = frozenset(
        {AssetType.REPOSITORY, AssetType.FIRMWARE_IMAGE, AssetType.CONTAINER_IMAGE}
    )
    supported_scan_modes = frozenset(
        {ScanMode.PASSIVE, ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED}
    )
    default_timeout_seconds = 300

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary(self) -> str | None:
        return resolve_binary(["gitleaks"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="gitleaks binary not found in PATH or configured tools directory.",
                licence_note="MIT",
            )
        version = probe_binary_version(binary, ["version"])
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=version,
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="MIT",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("gitleaks binary is not installed.")

        target = validate_no_option_injection(request.target_value)
        report_path = workdir / "gitleaks.json"
        argv = [
            binary,
            "detect",
            "--source",
            target,
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
        ]
        target_path = Path(target)
        no_git = bool(request.options.get("no_git")) or not (target_path / ".git").exists()
        if no_git:
            argv.append("--no-git")
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Gitleaks execution exceeded timeout.")

        report_path = workdir / "gitleaks.json"
        # Gitleaks uses exit 0 (clean / --exit-code 0) or 1 (leaks found); other codes are errors.
        if result.exit_code not in (0, 1) and not report_path.exists():
            raise RuntimeError(
                f"Gitleaks failed with exit code {result.exit_code}: {result.stderr[:500]}"
            )

        if not report_path.exists():
            return ParsedScannerResult(coverage_notes=["Gitleaks generated no report file."])

        entries = read_bounded_json(report_path)
        if not entries:
            return ParsedScannerResult(findings=[])
        if not isinstance(entries, list):
            raise TypeError("Expected JSON array from Gitleaks report.")

        findings: list[RawFindingRecord] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            rule_id = str(entry.get("RuleID") or "generic-secret")
            description_text = str(entry.get("Description") or f"Secret matched rule '{rule_id}'")
            file_path = str(entry.get("File") or "unknown")
            start_line = int(entry.get("StartLine") or 1)
            end_line = int(entry.get("EndLine") or start_line)
            raw_secret = entry.get("Secret")
            secret_str = str(raw_secret) if raw_secret is not None else "***"
            entropy = entry.get("Entropy")
            commit = str(entry.get("Commit") or "")

            severity = Severity.CRITICAL if "private-key" in rule_id.lower() else Severity.HIGH
            findings.append(
                RawFindingRecord(
                    title=f"Exposed Secret ({rule_id}) in {Path(file_path).name}",
                    category="secret_exposure",
                    severity=severity,
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.90,
                    source_scanner=self.name,
                    vuln_identifiers=["CWE-798"],
                    location=FindingLocation(
                        type="secret",
                        repository=request.target_value,
                        file_path=file_path,
                        line_start=start_line,
                        line_end=end_line,
                    ),
                    evidence_type="masked_secret",
                    evidence_summary=f"Gitleaks '{rule_id}' matched {file_path}:{start_line}",
                    evidence_payload={
                        "rule_id": rule_id,
                        "commit": commit[:12] if commit else None,
                        "entropy": float(entropy) if isinstance(entropy, (int, float)) else None,
                    },
                    description=(
                        f"{description_text}. Detected in '{file_path}' at line {start_line}."
                    ),
                    remediation=(
                        "Revoke and rotate the exposed credential immediately, remove it from "
                        "source/history, and inject secrets via runtime environment or vault."
                    ),
                    raw_secret=secret_str,
                )
            )
        return ParsedScannerResult(findings=findings, raw_output_path=str(report_path))
