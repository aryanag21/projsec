"""Slice 4.2: Nmap host discovery, port scanning, and service identification adapter."""

from pathlib import Path

from defusedxml import ElementTree as SafeET

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
    probe_binary_version,
    read_bounded_bytes,
    resolve_binary,
    validate_no_option_injection,
)
from shared.contracts.scanner import (
    ParsedScannerResult,
    RawFindingRecord,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import (
    AssetType,
    ConfidenceTier,
    RelationType,
    ScanMode,
    Severity,
)
from shared.schemas.finding import FindingLocation

# Risky exposed administrative, remote-access, cleartext, or database services (FR-24)
_RISKY_SERVICE_PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("ftp", Severity.HIGH, "Plaintext FTP service exposed on network"),
    23: ("telnet", Severity.CRITICAL, "Unencrypted Telnet remote-access service exposed"),
    445: ("microsoft-ds", Severity.HIGH, "SMB file-sharing port exposed"),
    1433: ("ms-sql-s", Severity.HIGH, "Microsoft SQL Server port exposed"),
    2375: ("docker", Severity.CRITICAL, "Unencrypted Docker daemon socket exposed"),
    3306: ("mysql", Severity.MEDIUM, "MySQL database port exposed"),
    3389: ("ms-wbt-server", Severity.HIGH, "Remote Desktop (RDP) service exposed"),
    5432: ("postgresql", Severity.MEDIUM, "PostgreSQL database port exposed"),
    5900: ("vnc", Severity.HIGH, "VNC remote desktop service exposed"),
    6379: ("redis", Severity.HIGH, "Redis in-memory database port exposed"),
    27017: ("mongodb", Severity.HIGH, "MongoDB database port exposed"),
}


class NmapAdapter(ScannerAdapter):
    """Host discovery and service/version detection without overlapping NSE vuln scripts."""

    name = "nmap"
    supported_asset_types = frozenset(
        {AssetType.HOST, AssetType.NETWORK_ZONE, AssetType.APPLICATION}
    )
    supported_scan_modes = frozenset({ScanMode.SAFE_ACTIVE, ScanMode.INTRUSIVE_APPROVED})
    default_timeout_seconds = 600

    def __init__(self, extra_bin_dirs: list[Path] | None = None) -> None:
        self._extra_bin_dirs = extra_bin_dirs or [Path(r"C:\Program Files (x86)\Nmap")]

    def _binary(self) -> str | None:
        return resolve_binary(["nmap"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details=(
                    "nmap binary not found. On Windows, install Nmap + Npcap via Wizard."
                ),
                licence_note="NPSL (User-installed / OEM-conditional)",
            )
        version = probe_binary_version(binary, ["--version"])
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=version,
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="NPSL (User-installed / OEM-conditional)",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("nmap binary is not installed.")

        target = validate_no_option_injection(request.target_value)
        xml_path = workdir / "nmap.xml"

        if bool(request.options.get("discovery_only")):
            return [binary, "-sn", "-PE", "-oX", str(xml_path), target]

        argv = [binary, "-sV", "-Pn", "--version-light", "-T3", "-oX", str(xml_path)]
        ports = request.options.get("ports")
        if isinstance(ports, str) and ports.strip() and not ports.strip().startswith("-"):
            argv.extend(["-p", ports.strip()])
        else:
            argv.extend(["--top-ports", "1000"])
        argv.append(target)
        return argv

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Nmap scan timed out.")

        xml_path = workdir / "nmap.xml"
        if result.exit_code != 0 and not xml_path.exists():
            raise RuntimeError(f"Nmap failed (exit={result.exit_code}): {result.stderr[:500]}")
        if not xml_path.exists():
            return ParsedScannerResult(coverage_notes=["Nmap generated no XML output."])

        xml_bytes = read_bounded_bytes(xml_path)
        root = SafeET.fromstring(xml_bytes)

        discovered_assets: list[dict[str, object]] = []
        findings: list[RawFindingRecord] = []

        for host_el in root.findall("host"):
            status_el = host_el.find("status")
            if status_el is not None and status_el.get("state") != "up":
                continue

            addr_el = host_el.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address")
            if addr_el is None:
                continue
            host_ip = addr_el.get("addr", "")
            if not host_ip:
                continue

            hostname_el = host_el.find("hostnames/hostname")
            hostname = hostname_el.get("name") if hostname_el is not None else None
            os_match_el = host_el.find("os/osmatch")
            os_name = os_match_el.get("name") if os_match_el is not None else None

            discovered_assets.append(
                {
                    "asset_type": AssetType.HOST.value,
                    "name": hostname or host_ip,
                    "identifier": host_ip,
                    "os_name": os_name,
                    "metadata": {"hostname": hostname, "discovered_by": "nmap"},
                }
            )

            ports_el = host_el.find("ports")
            if ports_el is None:
                continue

            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                port_num = int(port_el.get("portid", "0"))
                proto = port_el.get("protocol", "tcp")
                svc_el = port_el.find("service")
                svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
                product = svc_el.get("product") if svc_el is not None else None
                version = svc_el.get("version") if svc_el is not None else None

                svc_ident = f"{host_ip}:{port_num}/{proto}"
                discovered_assets.append(
                    {
                        "asset_type": AssetType.SERVICE.value,
                        "name": f"{svc_name} ({svc_ident})",
                        "identifier": svc_ident,
                        "parent_identifier": host_ip,
                        "relation_type": RelationType.EXPOSES.value,
                        "metadata": {
                            "host": host_ip,
                            "port": port_num,
                            "protocol": proto,
                            "service": svc_name,
                            "product": product,
                            "version": version,
                        },
                    }
                )

                banner = " ".join(p for p in (product, version) if p) or svc_name
                if port_num in _RISKY_SERVICE_PORTS:
                    _, severity, risk_summary = _RISKY_SERVICE_PORTS[port_num]
                    findings.append(
                        RawFindingRecord(
                            title=f"{risk_summary} ({svc_ident})",
                            category="exposed_risky_service",
                            severity=severity,
                            confidence_tier=ConfidenceTier.CONFIRMED,
                            confidence_score=0.95,
                            source_scanner=self.name,
                            vuln_identifiers=["CWE-284"],
                            location=FindingLocation(
                                type="port_service",
                                host=host_ip,
                                port=port_num,
                                protocol=proto,
                                component_name=product,
                                component_version=version,
                            ),
                            evidence_type="service_banner",
                            evidence_summary=f"Open {proto}/{port_num} identified as {banner}",
                            evidence_payload={
                                "host": host_ip,
                                "port": port_num,
                                "protocol": proto,
                                "service": svc_name,
                                "banner": banner,
                            },
                            description=(
                                f"Port {port_num}/{proto} on {host_ip} is open and serving "
                                f"'{banner}', which is flagged as an exposed sensitive service."
                            ),
                            remediation=(
                                "Restrict network reachability via host/network firewall rules, "
                                "disable legacy plaintext protocols, or bind to localhost/VPN only."
                            ),
                            asset_identifier_override=svc_ident,
                            asset_type_override=AssetType.SERVICE,
                            asset_name_override=f"{svc_name} ({svc_ident})",
                        )
                    )
                else:
                    findings.append(
                        RawFindingRecord(
                            title=f"Open Service Discovered: {svc_name} on {svc_ident}",
                            category="open_service",
                            severity=Severity.INFORMATIONAL,
                            confidence_tier=ConfidenceTier.CONFIRMED,
                            confidence_score=0.95,
                            source_scanner=self.name,
                            location=FindingLocation(
                                type="port_service",
                                host=host_ip,
                                port=port_num,
                                protocol=proto,
                                component_name=product,
                                component_version=version,
                            ),
                            evidence_type="service_banner",
                            evidence_summary=f"Open {proto}/{port_num} ({banner})",
                            evidence_payload={
                                "host": host_ip,
                                "port": port_num,
                                "protocol": proto,
                                "service": svc_name,
                                "banner": banner,
                            },
                            description=f"Service '{banner}' is listening on {svc_ident}.",
                            remediation=(
                                "Confirm this open port is business-required and firewalled."
                            ),
                            asset_identifier_override=svc_ident,
                            asset_type_override=AssetType.SERVICE,
                            asset_name_override=f"{svc_name} ({svc_ident})",
                        )
                    )

        return ParsedScannerResult(
            findings=findings,
            discovered_assets=discovered_assets,
            raw_output_path=str(xml_path),
        )
