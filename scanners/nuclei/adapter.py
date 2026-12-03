"""Slice 4.5: Nuclei template-based network, TLS, and exposure scanner adapter."""

from pathlib import Path
from typing import Any

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
    map_severity,
    probe_binary_version,
    read_bounded_jsonl,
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


class NucleiAdapter(ScannerAdapter):
    """Targeted CVE, TLS/certificate, and exposure template checks (MIT)."""

    name = "nuclei"
    supported_asset_types = frozenset(
        {AssetType.HOST, AssetType.SERVICE, AssetType.APPLICATION, AssetType.API_ENDPOINT}
    )
    supported_scan_modes = frozenset({ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED})
    default_timeout_seconds = 600

    def __init__(
        self,
        *,
        templates_dir: Path | None = None,
        extra_bin_dirs: list[Path] | None = None,
    ) -> None:
        self._templates_dir = templates_dir
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary(self) -> str | None:
        return resolve_binary(["nuclei"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="nuclei binary not found in PATH or configured tools directory.",
                licence_note="MIT",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["-version"]),
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="MIT",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("nuclei binary is not installed.")

        target = validate_no_option_injection(request.target_value)
        targets_file = workdir / "targets.txt"
        targets_file.write_text(f"{target}\n", encoding="utf-8")
        out_path = workdir / "nuclei.jsonl"

        argv = [
            binary,
            "-l",
            str(targets_file),
            "-jsonl",
            "-o",
            str(out_path),
            "-silent",
            "-no-interactsh",
            "-tags",
            "cve,ssl,tls,misconfig,exposure",
        ]
        if request.scan_mode != ScanMode.INTRUSIVE_APPROVED:
            argv.extend(["-exclude-tags", "dos,fuzz,intrusive"])
        if self._templates_dir is not None and self._templates_dir.exists():
            argv.extend(["-t", str(self._templates_dir)])
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Nuclei scan exceeded timeout.")

        out_path = workdir / "nuclei.jsonl"
        if result.exit_code != 0 and not out_path.exists():
            raise RuntimeError(f"Nuclei failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not out_path.exists():
            return ParsedScannerResult(coverage_notes=["Nuclei generated no JSONL output."])

        records = read_bounded_jsonl(out_path)
        findings: list[RawFindingRecord] = []

        for item in records:
            template_id = str(item.get("template-id") or "nuclei-template")
            info: dict[str, Any] = item.get("info") or {}
            title = str(info.get("name") or template_id)
            classification: dict[str, Any] = info.get("classification") or {}

            identifiers: list[str] = []
            for key in ("cve-id", "cwe-id"):
                val = classification.get(key)
                if isinstance(val, list):
                    identifiers.extend(str(v) for v in val if v)
                elif isinstance(val, str) and val:
                    identifiers.append(val)
            if not identifiers:
                identifiers.append(template_id)

            matched_at = str(item.get("matched-at") or item.get("host") or request.target_value)
            is_http = matched_at.startswith(("http://", "https://"))
            raw_port = item.get("port")
            port = int(raw_port) if raw_port is not None and str(raw_port).isdigit() else None

            loc = (
                FindingLocation(
                    type="url_endpoint",
                    endpoint=matched_at,
                    host=str(item.get("host") or ""),
                    port=port,
                )
                if is_http
                else FindingLocation(
                    type="port_service",
                    host=str(item.get("ip") or item.get("host") or request.target_value),
                    port=port,
                    protocol="tcp",
                )
            )

            tags = info.get("tags") or []
            category = (
                "tls_weakness"
                if any(t in {"ssl", "tls"} for t in tags)
                else "network_vulnerability"
            )
            findings.append(
                RawFindingRecord(
                    title=title,
                    category=category,
                    severity=map_severity(info.get("severity")),
                    confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                    confidence_score=0.85,
                    source_scanner=self.name,
                    vuln_identifiers=identifiers,
                    location=loc,
                    evidence_type="template_match",
                    evidence_summary=f"Template '{template_id}' matched {matched_at}",
                    evidence_payload={
                        "template_id": template_id,
                        "matched_at": matched_at,
                        "matcher_name": item.get("matcher-name"),
                        "extracted_results": item.get("extracted-results"),
                    },
                    description=str(info.get("description") or title),
                    remediation=str(
                        info.get("remediation")
                        or "Apply vendor security updates or harden the exposed service."
                    ),
                )
            )

        return ParsedScannerResult(findings=findings, raw_output_path=str(out_path))
