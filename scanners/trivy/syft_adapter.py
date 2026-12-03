"""Conditional Syft SBOM generator adapter (Apache-2.0, enabled via ENABLE_SYFT_FALLBACK)."""

from pathlib import Path

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
    probe_binary_version,
    read_bounded_json,
    resolve_binary,
    validate_no_option_injection,
)
from shared.contracts.scanner import (
    DiscoveredDependencyRecord,
    ParsedScannerResult,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ScanMode


class SyftAdapter(ScannerAdapter):
    """Conditional dedicated SBOM generator enabled only when Trivy SBOM fallback is requested."""

    name = "syft"
    supported_asset_types = frozenset(
        {AssetType.REPOSITORY, AssetType.CONTAINER_IMAGE, AssetType.FIRMWARE_IMAGE}
    )
    supported_scan_modes = frozenset({ScanMode.PASSIVE, ScanMode.SAFE_ACTIVE})
    default_timeout_seconds = 300

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []

    def _binary(self) -> str | None:
        return resolve_binary(["syft"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="syft binary not found (optional SBOM fallback disabled or absent).",
                licence_note="Apache 2.0",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["version"]),
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="Apache 2.0",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("syft binary is not installed.")

        target = validate_no_option_injection(request.target_value)
        out_path = workdir / "syft.cdx.json"
        return [binary, target, "-o", f"cyclonedx-json={out_path}", "-q"]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Syft SBOM generation timed out.")

        out_path = workdir / "syft.cdx.json"
        if result.exit_code != 0 and not out_path.exists():
            raise RuntimeError(f"Syft failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not out_path.exists():
            return ParsedScannerResult(coverage_notes=["Syft produced no CycloneDX SBOM."])

        data = read_bounded_json(out_path)
        if not isinstance(data, dict):
            return ParsedScannerResult()

        deps: list[DiscoveredDependencyRecord] = []
        for comp in data.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "")
            if not name:
                continue
            licenses: list[str] = []
            for lic in comp.get("licenses") or []:
                if isinstance(lic, dict) and isinstance(lic.get("license"), dict):
                    lic_id = lic["license"].get("id") or lic["license"].get("name")
                    if lic_id:
                        licenses.append(str(lic_id))
            deps.append(
                DiscoveredDependencyRecord(
                    purl=str(comp.get("purl")) if comp.get("purl") else None,
                    name=name,
                    version=str(comp.get("version") or "unknown"),
                    ecosystem=str(comp.get("type") or "library"),
                    is_direct=True,
                    license=", ".join(licenses) if licenses else None,
                )
            )
        return ParsedScannerResult(
            discovered_dependencies=deps,
            coverage_notes=[f"Generated CycloneDX SBOM with {len(deps)} components."],
            raw_output_path=str(out_path),
        )
