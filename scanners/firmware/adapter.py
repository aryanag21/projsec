"""Slice 4.9: Firmware analysis adapters (EMBA static-only & Binwalk v3 fallback/triage)."""

import csv
import os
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
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode, Severity
from shared.schemas.finding import FindingLocation

_MAX_EXTRACTED_FILES = 20_000
_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024  # 512 MiB extraction bomb ceiling


def validate_extracted_tree(extract_root: Path) -> tuple[int, int]:
    """Verify extracted firmware tree against symlink escapes, traversal, and size bombs.

    Returns (file_count, total_bytes).
    """
    resolved_root = extract_root.resolve()
    file_count = 0
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_dir = Path(dirpath)
        for name in [*dirnames, *filenames]:
            candidate = current_dir / name
            if candidate.is_symlink():
                target = candidate.resolve(strict=False)
                if not target.is_relative_to(resolved_root):
                    raise ValueError(
                        f"Symlink escape in firmware: '{candidate}' -> '{target}'"
                    )
                continue

            resolved = candidate.resolve(strict=False)
            if not resolved.is_relative_to(resolved_root):
                raise ValueError(f"Path traversal detected in extracted firmware: '{candidate}'")

            if candidate.is_file():
                file_count += 1
                total_bytes += candidate.stat().st_size
                if file_count > _MAX_EXTRACTED_FILES:
                    raise ValueError("Extracted firmware exceeds file count safety limit.")
                if total_bytes > _MAX_EXTRACTED_BYTES:
                    raise ValueError("Extracted firmware exceeds byte quota safety limit.")

    return file_count, total_bytes


class BinwalkAdapter(ScannerAdapter):
    """Binwalk v3 (MIT) firmware signature triage and lightweight static extraction fallback."""

    name = "binwalk"
    supported_asset_types = frozenset({AssetType.FIRMWARE_IMAGE})
    supported_scan_modes = frozenset({ScanMode.PASSIVE})
    default_timeout_seconds = 600

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary(self) -> str | None:
        return resolve_binary(["binwalk3", "binwalk"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="binwalk3/binwalk binary not found.",
                licence_note="MIT",
            )
        mode = "local" if os.name != "nt" else "local_limited"
        note = (
            ""
            if os.name != "nt"
            else "Windows native extraction may need WSL/Linux worker for SquashFS/JFFS2."
        )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["--version"]),
            execution_mode=mode,
            details=f"Resolved at {binary}. {note}".strip(),
            licence_note="MIT",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("binwalk3 binary is not installed.")

        fw_path = validate_no_option_injection(request.target_value)
        json_log = workdir / "binwalk.json"
        argv = [binary, "-l", str(json_log), "-E", "-q"]
        if bool(request.options.get("extract", False)):
            extract_dir = workdir / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)
            argv.extend(["-e", "-M", "-C", str(extract_dir)])
        argv.append(fw_path)
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Binwalk execution timed out.")

        json_log = workdir / "binwalk.json"
        if result.exit_code != 0 and not json_log.exists():
            raise RuntimeError(f"Binwalk failed (exit={result.exit_code}): {result.stderr[:500]}")

        findings: list[RawFindingRecord] = []
        notes: list[str] = []

        extract_dir = workdir / "extracted"
        if extract_dir.exists():
            files_count, total_bytes = validate_extracted_tree(extract_dir)
            notes.append(f"Safely extracted {files_count} files ({total_bytes} bytes).")

        if json_log.exists():
            data = read_bounded_json(json_log)
            signatures: list[Any] = []
            if isinstance(data, list):
                signatures = data
            elif isinstance(data, dict):
                signatures = data.get("FileMap") or data.get("signatures") or []

            if signatures:
                findings.append(
                    RawFindingRecord(
                        title=f"Firmware Binary Structure ({len(signatures)} signatures)",
                        category="firmware_structure",
                        severity=Severity.INFORMATIONAL,
                        confidence_tier=ConfidenceTier.CONFIRMED,
                        confidence_score=0.95,
                        source_scanner=self.name,
                        location=FindingLocation(
                            type="firmware_path",
                            file_path=Path(request.target_value).name,
                        ),
                        evidence_type="firmware_signatures",
                        evidence_summary=f"Binwalk found {len(signatures)} signatures",
                        evidence_payload={"signature_count": len(signatures)},
                        description="Static firmware carving mapped embedded sections/filesystems.",
                        remediation="Inspect extracted filesystem components for secrets & CVEs.",
                    )
                )

        return ParsedScannerResult(
            findings=findings,
            coverage_notes=notes,
            raw_output_path=str(json_log) if json_log.exists() else None,
        )


class EmbaAdapter(ScannerAdapter):
    """EMBA (GPL-3.0) static-only firmware security analyzer (Linux Docker or Linux Worker)."""

    name = "emba"
    supported_asset_types = frozenset({AssetType.FIRMWARE_IMAGE})
    supported_scan_modes = frozenset({ScanMode.PASSIVE})
    requires_linux_worker_on_windows = True
    default_timeout_seconds = 1800

    def __init__(
        self,
        *,
        extra_bin_dirs: list[Path] | None = None,
        linux_worker_url: str | None = None,
        static_profile_path: Path | None = None,
    ) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []
        self._linux_worker_url = linux_worker_url
        self._static_profile_path = static_profile_path

    def _binary(self) -> str | None:
        return resolve_binary(["emba"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        if os.name == "nt":
            if self._linux_worker_url:
                return ToolHealthStatus(
                    tool_name=self.name,
                    available=True,
                    execution_mode="linux_worker",
                    details=(
                        f"Dispatched to Linux worker ({self._linux_worker_url}) static-only mode."
                    ),
                    licence_note="GPL-3.0 (Isolated external container/worker)",
                )
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details=(
                    "EMBA requires x86_64 Linux + Docker (>=16 GB RAM); configure a "
                    "Controlled Linux Analysis Worker or use Binwalk fallback."
                ),
                licence_note="GPL-3.0 (Isolated external container/worker)",
            )
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="EMBA not installed on Linux host.",
                licence_note="GPL-3.0 (Isolated external container/worker)",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["-V"]),
            execution_mode="local",
            details=f"Resolved at {binary} (static-only profile; Qemu emulation disabled)",
            licence_note="GPL-3.0 (Isolated external container/worker)",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("EMBA is not available on this host.")

        fw_path = validate_no_option_injection(request.target_value)
        log_dir = workdir / "emba_logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        # Strict static-only invocation: never run dynamic Qemu emulation in v1.0
        argv = [binary, "-l", str(log_dir), "-f", fw_path]
        if self._static_profile_path is not None and self._static_profile_path.exists():
            argv.extend(["-p", str(self._static_profile_path)])
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("EMBA firmware scan timed out.")

        log_dir = workdir / "emba_logs"
        csv_dir = log_dir / "csv_logs"
        if result.exit_code != 0 and not csv_dir.exists():
            raise RuntimeError(f"EMBA failed (exit={result.exit_code}): {result.stderr[:500]}")

        findings: list[RawFindingRecord] = []
        notes: list[str] = [
            "EMBA static-only profile executed (dynamic emulation excluded per v1.0)."
        ]

        if not csv_dir.exists():
            return ParsedScannerResult(
                findings=findings,
                coverage_notes=[*notes, "No EMBA csv_logs directory produced."],
            )

        # Parse vulnerability CSV (e.g. f20_vul_aggregator.csv) and credential/key CSVs
        for csv_path in sorted(csv_dir.glob("*.csv")):
            with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh, delimiter=";")
                for row in reader:
                    cve_id = str(row.get("CVE") or row.get("CVEs") or "").strip()
                    binary_name = str(row.get("BINARY") or row.get("Binary") or "").strip()
                    version = str(row.get("VERSION") or row.get("Version") or "").strip()
                    cvss_str = str(row.get("CVSS") or row.get("Max CVSS") or "").strip()

                    if cve_id and cve_id.startswith("CVE-"):
                        sev = _cvss_to_severity(cvss_str)
                        findings.append(
                            RawFindingRecord(
                                title=f"Firmware CVE {cve_id} in {binary_name or 'component'}",
                                category="firmware_vulnerability",
                                severity=sev,
                                confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                                confidence_score=0.82,
                                source_scanner=self.name,
                                vuln_identifiers=[cve_id],
                                location=FindingLocation(
                                    type="package",
                                    component_name=binary_name or "unknown",
                                    component_version=version or None,
                                    file_path=Path(request.target_value).name,
                                ),
                                evidence_type="cve_match",
                                evidence_summary=(
                                    f"EMBA {csv_path.name}: {cve_id} in {binary_name} {version}"
                                ),
                                evidence_payload={
                                    "csv_source": csv_path.name,
                                    "binary": binary_name,
                                    "version": version,
                                    "cvss": cvss_str,
                                },
                                description=(
                                    f"Firmware component '{binary_name}' ({version}) matched "
                                    f"{cve_id} (CVSS {cvss_str or 'N/A'})."
                                ),
                                remediation=(
                                    "Update embedded firmware package and rebuild image."
                                ),
                            )
                        )
                        continue

                    # Generic static firmware findings (credentials, private keys, debug configs)
                    finding_title = str(
                        row.get("TITLE") or row.get("FINDING") or row.get("Message") or ""
                    ).strip()
                    file_loc = str(row.get("FILE") or row.get("PATH") or "").strip()
                    raw_secret = row.get("SECRET") or row.get("PASSWORD")
                    if finding_title:
                        findings.append(
                            RawFindingRecord(
                                title=finding_title,
                                category="firmware_weakness",
                                severity=map_severity(row.get("SEVERITY")),
                                confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                                confidence_score=0.80,
                                source_scanner=self.name,
                                location=FindingLocation(
                                    type="secret" if raw_secret else "firmware_path",
                                    file_path=file_loc or Path(request.target_value).name,
                                ),
                                evidence_type="masked_secret" if raw_secret else "firmware_finding",
                                evidence_summary=f"EMBA {csv_path.name}: {finding_title}",
                                evidence_payload={"csv_source": csv_path.name, "path": file_loc},
                                description=str(row.get("DESCRIPTION") or finding_title),
                                remediation=str(
                                    row.get("REMEDIATION")
                                    or "Remove hardcoded secrets/keys and harden firmware config."
                                ),
                                raw_secret=str(raw_secret) if raw_secret else None,
                            )
                        )

        return ParsedScannerResult(
            findings=findings,
            coverage_notes=notes,
            raw_output_path=str(csv_dir),
        )


def _cvss_to_severity(cvss_raw: str) -> Severity:
    try:
        score = float(cvss_raw)
    except ValueError:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFORMATIONAL
