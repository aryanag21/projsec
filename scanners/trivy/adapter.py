"""Slice 4.3: Trivy CVE, container image, rootfs, Dockerfile & SBOM adapter."""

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
    DiscoveredDependencyRecord,
    ParsedScannerResult,
    RawFindingRecord,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode
from shared.schemas.finding import FindingLocation


class TrivyAdapter(ScannerAdapter):
    """Primary CVE, container, rootfs, and Dockerfile config scanner (Apache-2.0)."""

    name = "trivy"
    supported_asset_types = frozenset(
        {
            AssetType.REPOSITORY,
            AssetType.CONTAINER_IMAGE,
            AssetType.HOST,
            AssetType.FIRMWARE_IMAGE,
        }
    )
    supported_scan_modes = frozenset(
        {ScanMode.PASSIVE, ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED}
    )
    default_timeout_seconds = 600

    def __init__(
        self,
        extra_bin_dirs: list[Path] | None = None,
        cache_dir: Path | None = None,
    ) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []
        self._cache_dir = cache_dir

    def _binary(self) -> str | None:
        return resolve_binary(["trivy"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="trivy binary not found in PATH or configured tools directory.",
                licence_note="Apache 2.0",
            )
        version = probe_binary_version(binary, ["--version"])
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=version,
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="Apache 2.0",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("trivy binary is not installed.")

        target = validate_no_option_injection(request.target_value)
        out_path = workdir / "trivy.json"

        subcmd = str(request.options.get("trivy_subcommand") or "")
        if not subcmd:
            subcmd = "image" if request.asset_type == AssetType.CONTAINER_IMAGE else "fs"

        # Gitleaks handles secrets; Checkov handles Terraform/K8s/CFN IaC.
        scanners = "vuln,misconfig" if request.options.get("include_misconfig") else "vuln"
        if subcmd == "image":
            scanners = "vuln,misconfig"

        argv = [
            binary,
            subcmd,
            "--scanners",
            scanners,
            "--list-all-pkgs",
            "--format",
            "json",
            "--output",
            str(out_path),
            "--quiet",
        ]
        if self._cache_dir is not None:
            argv.extend(["--cache-dir", str(self._cache_dir)])
        if bool(request.options.get("offline", True)):
            argv.extend(["--offline-scan", "--skip-db-update"])
        argv.append(target)
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Trivy scan exceeded timeout.")

        out_path = workdir / "trivy.json"
        if result.exit_code != 0 and not out_path.exists():
            raise RuntimeError(f"Trivy failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not out_path.exists():
            return ParsedScannerResult(coverage_notes=["Trivy generated no JSON report."])

        data = read_bounded_json(out_path)
        if not isinstance(data, dict):
            return ParsedScannerResult()

        findings: list[RawFindingRecord] = []
        dependencies: list[DiscoveredDependencyRecord] = []
        seen_deps: set[tuple[str, str, str]] = set()

        results: list[Any] = data.get("Results") or []
        for target_result in results:
            if not isinstance(target_result, dict):
                continue
            target_file = str(target_result.get("Target") or request.target_value)
            ecosystem = str(target_result.get("Type") or "unknown")

            for pkg in target_result.get("Packages") or []:
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("Name") or "")
                version = str(pkg.get("Version") or "")
                if not name:
                    continue
                dep_key = (name, version, ecosystem)
                if dep_key not in seen_deps:
                    seen_deps.add(dep_key)
                    purl = None
                    pkg_id = pkg.get("Identifier")
                    if isinstance(pkg_id, dict):
                        purl = pkg_id.get("PURL")
                    licenses = pkg.get("Licenses")
                    lic_str = (
                        ", ".join(str(x) for x in licenses)
                        if isinstance(licenses, list) and licenses
                        else None
                    )
                    dependencies.append(
                        DiscoveredDependencyRecord(
                            purl=str(purl) if purl else None,
                            name=name,
                            version=version,
                            ecosystem=ecosystem,
                            is_direct=bool(pkg.get("Relationship", "direct") == "direct"),
                            license=lic_str,
                        )
                    )

            for vuln in target_result.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN-CVE")
                pkg_name = str(vuln.get("PkgName") or "unknown")
                installed = str(vuln.get("InstalledVersion") or "")
                fixed = vuln.get("FixedVersion")
                cwe_ids = [str(c) for c in (vuln.get("CweIDs") or []) if c]
                identifiers = [vuln_id, *cwe_ids]
                purl = None
                pkg_id = vuln.get("PkgIdentifier")
                if isinstance(pkg_id, dict):
                    purl = pkg_id.get("PURL")

                # Add vulnerable package if --list-all-pkgs wasn't present
                dep_key = (pkg_name, installed, ecosystem)
                if pkg_name and dep_key not in seen_deps:
                    seen_deps.add(dep_key)
                    dependencies.append(
                        DiscoveredDependencyRecord(
                            purl=str(purl) if purl else None,
                            name=pkg_name,
                            version=installed,
                            ecosystem=ecosystem,
                            is_direct=True,
                        )
                    )

                fix_hint = (
                    f"Upgrade '{pkg_name}' from {installed} to {fixed}."
                    if fixed
                    else (
                        f"No fixed version listed yet for '{pkg_name}' ({installed}); "
                        "apply compensating controls."
                    )
                )
                findings.append(
                    RawFindingRecord(
                        title=f"{vuln_id} in {pkg_name}@{installed}",
                        category="dependency_vulnerability",
                        severity=map_severity(vuln.get("Severity")),
                        confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                        confidence_score=0.85,
                        source_scanner=self.name,
                        vuln_identifiers=identifiers,
                        location=FindingLocation(
                            type="package",
                            file_path=target_file,
                            component_name=pkg_name,
                            component_version=installed,
                            purl=str(purl) if purl else None,
                        ),
                        evidence_type="cve_match",
                        evidence_summary=f"{vuln_id} on {pkg_name}=={installed} ({target_file})",
                        evidence_payload={
                            "vulnerability_id": vuln_id,
                            "package": pkg_name,
                            "installed_version": installed,
                            "fixed_version": fixed,
                            "primary_url": vuln.get("PrimaryURL"),
                            "exploitability_note": "Version match only; confirm reachability.",
                        },
                        description=str(vuln.get("Description") or vuln.get("Title") or vuln_id),
                        remediation=fix_hint,
                    )
                )

            for misconf in target_result.get("Misconfigurations") or []:
                if not isinstance(misconf, dict):
                    continue
                if str(misconf.get("Status") or "FAIL").upper() != "FAIL":
                    continue
                rule_id = str(misconf.get("ID") or misconf.get("AVDID") or "TRIVY-MISCONF")
                cause = misconf.get("CauseMetadata") or {}
                start_line = int(cause.get("StartLine") or 1) if isinstance(cause, dict) else 1
                findings.append(
                    RawFindingRecord(
                        title=str(misconf.get("Title") or rule_id),
                        category="container_misconfig",
                        severity=map_severity(misconf.get("Severity")),
                        confidence_tier=ConfidenceTier.SCANNER_REPORTED,
                        confidence_score=0.85,
                        source_scanner=self.name,
                        vuln_identifiers=[rule_id],
                        location=FindingLocation(
                            type="file_line",
                            file_path=target_file,
                            line_start=start_line,
                        ),
                        evidence_type="config_issue",
                        evidence_summary=f"Trivy misconfig {rule_id} at {target_file}:{start_line}",
                        evidence_payload={"rule_id": rule_id, "target": target_file},
                        description=str(
                            misconf.get("Description") or misconf.get("Message") or rule_id
                        ),
                        remediation=str(
                            misconf.get("Resolution")
                            or "Review container/config security hardening."
                        ),
                    )
                )

        return ParsedScannerResult(
            findings=findings,
            discovered_dependencies=dependencies,
            raw_output_path=str(out_path),
        )
