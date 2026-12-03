"""Slice 4.4: Semgrep CE / Opengrep SAST adapter with licence-safe rule-pack selection."""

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
from shared.schemas.enums import AssetType, ConfidenceTier, SASTProfile, ScanMode
from shared.schemas.finding import FindingLocation


class SemgrepAdapter(ScannerAdapter):
    """Multi-language static code analysis (never bundles restricted semgrep-rules)."""

    name = "semgrep"
    supported_asset_types = frozenset({AssetType.REPOSITORY, AssetType.FIRMWARE_IMAGE})
    supported_scan_modes = frozenset(
        {ScanMode.PASSIVE, ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED}
    )
    default_timeout_seconds = 600

    def __init__(
        self,
        *,
        sast_profile: SASTProfile = SASTProfile.SEMGREP_OPEN_RULES,
        rules_dir: Path | None = None,
        extra_bin_dirs: list[Path] | None = None,
    ) -> None:
        self._sast_profile = sast_profile
        self._rules_dir = rules_dir
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary_candidates(self) -> list[str]:
        if self._sast_profile == SASTProfile.OPENGREP_OPEN_RULES:
            return ["opengrep", "semgrep"]
        return ["semgrep"]

    def _binary(self) -> str | None:
        return resolve_binary(self._binary_candidates(), self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details=(
                    f"SAST binary ({'/'.join(self._binary_candidates())}) not found; "
                    f"profile={self._sast_profile.value}"
                ),
                licence_note="LGPL-2.1 engine; audited open/custom or user-local rules only",
            )
        if self._rules_dir is None or not self._rules_dir.exists():
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                version=probe_binary_version(binary, ["--version"]),
                execution_mode="unavailable",
                details="No local SAST rule directory configured (SECPLATFORM_SAST_RULES_DIR).",
                licence_note="LGPL-2.1 engine; audited open/custom or user-local rules only",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["--version"]),
            execution_mode="local",
            details=f"Resolved {binary} with rules at {self._rules_dir}",
            licence_note="LGPL-2.1 engine; audited open/custom or user-local rules only",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("Semgrep/Opengrep binary is not installed.")
        if self._rules_dir is None or not self._rules_dir.exists():
            raise FileNotFoundError("Configured SAST rules directory does not exist.")

        target = validate_no_option_injection(request.target_value)
        out_path = workdir / "semgrep.json"
        return [
            binary,
            "scan",
            "--config",
            str(self._rules_dir),
            "--json",
            "--output",
            str(out_path),
            "--metrics=off",
            "--no-git-ignore",
            target,
        ]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Semgrep SAST scan exceeded timeout.")

        out_path = workdir / "semgrep.json"
        if result.exit_code not in (0, 1) and not out_path.exists():
            raise RuntimeError(f"Semgrep failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not out_path.exists():
            return ParsedScannerResult(coverage_notes=["Semgrep produced no JSON report."])

        data = read_bounded_json(out_path)
        if not isinstance(data, dict):
            return ParsedScannerResult()

        findings: list[RawFindingRecord] = []
        notes: list[str] = []
        for err in data.get("errors") or []:
            if isinstance(err, dict) and err.get("message"):
                notes.append(f"Semgrep warning: {str(err['message'])[:160]}")

        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            check_id = str(item.get("check_id") or "sast-rule")
            extra: dict[str, Any] = item.get("extra") or {}
            metadata: dict[str, Any] = extra.get("metadata") or {}

            # Avoid duplicating secret findings covered primarily by Gitleaks
            if str(metadata.get("category", "")).lower() == "secrets":
                continue

            file_path = str(item.get("path") or "unknown")
            start = item.get("start") or {}
            end = item.get("end") or {}
            line_start = int(start.get("line") or 1)
            line_end = int(end.get("line") or line_start)

            cwe_raw = metadata.get("cwe") or []
            if isinstance(cwe_raw, str):
                cwes = [cwe_raw.split(":")[0].strip()]
            elif isinstance(cwe_raw, list):
                cwes = [str(c).split(":")[0].strip() for c in cwe_raw if c]
            else:
                cwes = []

            message = str(extra.get("message") or f"Static rule '{check_id}' matched.")
            fix_guidance = str(
                extra.get("fix")
                or metadata.get("fix")
                or "Review tainted data flow and apply parameterised/safe APIs."
            )

            findings.append(
                RawFindingRecord(
                    title=f"SAST: {check_id} in {Path(file_path).name}",
                    category=str(metadata.get("category") or "sast_weakness"),
                    severity=map_severity(extra.get("severity")),
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.80,
                    source_scanner=self.name,
                    vuln_identifiers=cwes,
                    location=FindingLocation(
                        type="file_line",
                        repository=request.target_value,
                        file_path=file_path,
                        line_start=line_start,
                        line_end=line_end,
                    ),
                    evidence_type="code_snippet",
                    evidence_summary=f"{check_id} at {file_path}:{line_start}",
                    evidence_payload={
                        "check_id": check_id,
                        "line_start": line_start,
                        "line_end": line_end,
                        "snippet": str(extra.get("lines") or "")[:500],
                    },
                    description=message,
                    remediation=fix_guidance,
                )
            )

        return ParsedScannerResult(
            findings=findings,
            coverage_notes=notes[:10],
            raw_output_path=str(out_path),
        )
