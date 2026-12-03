"""Slice 4.8: Zeek passive network protocol, plaintext leakage, and TLS analysis adapter."""

import ipaddress
import os
from pathlib import Path

from scanners.base.adapter import ScannerAdapter, SubprocessResult
from scanners.base.io import (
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
from shared.schemas.enums import AssetType, ConfidenceTier, ScanMode, Severity
from shared.schemas.finding import FindingLocation

_PLAINTEXT_SERVICES = {"telnet", "ftp", "rlogin", "rsh", "http"}


def _is_external_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)


class ZeekAdapter(ScannerAdapter):
    """Passive traffic parser consuming Zeek JSON logs (native Linux or Windows Linux-worker)."""

    name = "zeek"
    supported_asset_types = frozenset(
        {AssetType.HOST, AssetType.NETWORK_ZONE, AssetType.APPLICATION}
    )
    supported_scan_modes = frozenset({ScanMode.PASSIVE})
    requires_linux_worker_on_windows = True
    default_timeout_seconds = 600

    def __init__(
        self,
        *,
        extra_bin_dirs: list[Path] | None = None,
        linux_worker_url: str | None = None,
    ) -> None:
        self._extra_bin_dirs = extra_bin_dirs or []
        self._linux_worker_url = linux_worker_url

    def _binary(self) -> str | None:
        return resolve_binary(["zeek"], self._extra_bin_dirs)

    def check_availability(self) -> ToolHealthStatus:
        binary = self._binary()
        if os.name == "nt":
            if self._linux_worker_url:
                return ToolHealthStatus(
                    tool_name=self.name,
                    available=True,
                    execution_mode="linux_worker",
                    details=(
                        f"Windows Npcap capture -> offline PCAP via Linux worker "
                        f"({self._linux_worker_url})."
                    ),
                    licence_note="BSD 3-Clause",
                )
            if binary is None:
                return ToolHealthStatus(
                    tool_name=self.name,
                    available=False,
                    execution_mode="unavailable",
                    details=(
                        "Native Windows Zeek live capture is not production-ready; "
                        "configure a Controlled Linux Analysis Worker for PCAP protocol analysis."
                    ),
                    licence_note="BSD 3-Clause",
                )
        if binary is None:
            return ToolHealthStatus(
                tool_name=self.name,
                available=False,
                execution_mode="unavailable",
                details="zeek binary not found.",
                licence_note="BSD 3-Clause",
            )
        return ToolHealthStatus(
            tool_name=self.name,
            available=True,
            version=probe_binary_version(binary, ["--version"]),
            execution_mode="local",
            details=f"Resolved at {binary}",
            licence_note="BSD 3-Clause",
        )

    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        binary = self._binary()
        if binary is None:
            raise FileNotFoundError("zeek binary is not installed locally.")

        pcap_path = request.options.get("pcap_path")
        if isinstance(pcap_path, str) and pcap_path.strip():
            safe_pcap = validate_no_option_injection(pcap_path)
            return [
                binary,
                "-r",
                safe_pcap,
                "-C",
                "LogAscii::use_json=T",
                f"Log::default_logdir={workdir}",
            ]

        iface = validate_no_option_injection(request.target_value)
        return [
            binary,
            "-i",
            iface,
            "-C",
            "LogAscii::use_json=T",
            f"Log::default_logdir={workdir}",
        ]

    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        if result.timed_out:
            raise TimeoutError("Zeek traffic analysis timed out.")
        if result.exit_code != 0 and not any(workdir.glob("*.log")):
            raise RuntimeError(f"Zeek failed (exit={result.exit_code}): {result.stderr[:500]}")

        findings: list[RawFindingRecord] = []
        notes: list[str] = []

        # 1. Connection log: plaintext protocols & external outbound connections (FR-29, FR-31)
        conn_log = workdir / "conn.log"
        if conn_log.exists():
            seen_external: set[tuple[str, str, int]] = set()
            for entry in read_bounded_jsonl(conn_log):
                src = str(entry.get("id.orig_h") or "")
                dst = str(entry.get("id.resp_h") or "")
                dport = int(entry.get("id.resp_p") or 0)
                proto = str(entry.get("proto") or "tcp")
                service = str(entry.get("service") or "").lower()

                if service in {"telnet", "ftp", "rlogin", "rsh"}:
                    findings.append(
                        RawFindingRecord(
                            title=f"Plaintext Protocol Detected ({service.upper()})",
                            category="plaintext_traffic",
                            severity=Severity.HIGH,
                            confidence_tier=ConfidenceTier.CONFIRMED,
                            confidence_score=0.95,
                            source_scanner=self.name,
                            vuln_identifiers=["CWE-319"],
                            location=FindingLocation(
                                type="traffic_flow",
                                src_ip=src,
                                dst_ip=dst,
                                dst_port=dport,
                                protocol=service,
                            ),
                            evidence_type="packet_meta",
                            evidence_summary=f"{src} -> {dst}:{dport} used {service}",
                            evidence_payload={
                                "src_ip": src,
                                "dst_ip": dst,
                                "dst_port": dport,
                                "service": service,
                                "proto": proto,
                                "ts": entry.get("ts"),
                            },
                            description=(
                                f"Cleartext {service.upper()} session observed from {src} to "
                                f"{dst}:{dport}."
                            ),
                            remediation=(
                                f"Replace {service.upper()} with SSH/SFTP or TLS transport."
                            ),
                        )
                    )

                if dst and _is_external_ip(dst):
                    ext_key = (src, dst, dport)
                    if ext_key not in seen_external:
                        seen_external.add(ext_key)
                        findings.append(
                            RawFindingRecord(
                                title=f"External Network Communication to {dst}:{dport}",
                                category="external_communication",
                                severity=Severity.INFORMATIONAL,
                                confidence_tier=ConfidenceTier.CONFIRMED,
                                confidence_score=0.95,
                                source_scanner=self.name,
                                location=FindingLocation(
                                    type="traffic_flow",
                                    src_ip=src,
                                    dst_ip=dst,
                                    dst_port=dport,
                                    protocol=service or proto,
                                ),
                                evidence_type="packet_meta",
                                evidence_summary=f"Outbound flow {src} -> {dst}:{dport}",
                                evidence_payload={
                                    "src_ip": src,
                                    "dst_ip": dst,
                                    "dst_port": dport,
                                    "service": service or proto,
                                    "ts": entry.get("ts"),
                                },
                                description=(
                                    f"Internal host {src} communicated with external IP "
                                    f"{dst}:{dport}."
                                ),
                                remediation=(
                                    "Verify this external destination is expected and authorised."
                                ),
                            )
                        )

        # 2. HTTP log: detect cleartext credentials/tokens (FR-30, NFR-30 masked!)
        http_log = workdir / "http.log"
        if http_log.exists():
            for entry in read_bounded_jsonl(http_log):
                src = str(entry.get("id.orig_h") or "")
                dst = str(entry.get("id.resp_h") or "")
                dport = int(entry.get("id.resp_p") or 80)
                username = entry.get("username")
                password = entry.get("password")
                auth_header = entry.get("authorization")
                raw_leak = str(password or auth_header or "")
                if username or raw_leak:
                    findings.append(
                        RawFindingRecord(
                            title=f"Cleartext Credential/Token Exposure over HTTP to {dst}:{dport}",
                            category="traffic_credential_leakage",
                            severity=Severity.CRITICAL,
                            confidence_tier=ConfidenceTier.CONFIRMED,
                            confidence_score=0.98,
                            source_scanner=self.name,
                            vuln_identifiers=["CWE-319", "CWE-522"],
                            location=FindingLocation(
                                type="traffic_flow",
                                src_ip=src,
                                dst_ip=dst,
                                dst_port=dport,
                                protocol="http",
                                endpoint=str(entry.get("uri") or "/"),
                            ),
                            evidence_type="masked_secret",
                            evidence_summary=f"Cleartext HTTP auth observed {src} -> {dst}:{dport}",
                            evidence_payload={
                                "src_ip": src,
                                "dst_ip": dst,
                                "dst_port": dport,
                                "method": entry.get("method"),
                                "host": entry.get("host"),
                                "uri": entry.get("uri"),
                                "username": username,
                                "ts": entry.get("ts"),
                            },
                            description=(
                                f"Plaintext HTTP authentication material observed between {src} "
                                f"and {dst}:{dport}."
                            ),
                            remediation=(
                                "Enforce HTTPS/TLS everywhere and rotate exposed credentials."
                            ),
                            raw_secret=raw_leak or str(username),
                        )
                    )

        # 3. SSL/TLS log: weak protocols or untrusted/expired certs (FR-23, FR-29)
        ssl_log = workdir / "ssl.log"
        if ssl_log.exists():
            for entry in read_bounded_jsonl(ssl_log):
                src = str(entry.get("id.orig_h") or "")
                dst = str(entry.get("id.resp_h") or "")
                dport = int(entry.get("id.resp_p") or 443)
                version = str(entry.get("version") or "")
                validation = str(entry.get("validation_status") or "ok").lower()
                is_weak_ver = version in {"SSLv2", "SSLv3", "TLSv10", "TLSv11"}
                is_bad_cert = validation not in {"ok", "none", ""}
                if is_weak_ver or is_bad_cert:
                    findings.append(
                        RawFindingRecord(
                            title=f"Weak TLS/Certificate Observed on {dst}:{dport}",
                            category="tls_weakness",
                            severity=Severity.HIGH if is_weak_ver else Severity.MEDIUM,
                            confidence_tier=ConfidenceTier.CONFIRMED,
                            confidence_score=0.95,
                            source_scanner=self.name,
                            vuln_identifiers=["CWE-326" if is_weak_ver else "CWE-295"],
                            location=FindingLocation(
                                type="traffic_flow",
                                src_ip=src,
                                dst_ip=dst,
                                dst_port=dport,
                                protocol="tls",
                            ),
                            evidence_type="packet_meta",
                            evidence_summary=f"TLS version={version}, validation={validation}",
                            evidence_payload={
                                "src_ip": src,
                                "dst_ip": dst,
                                "dst_port": dport,
                                "tls_version": version,
                                "validation_status": validation,
                                "server_name": entry.get("server_name"),
                            },
                            description=(
                                f"TLS handshake to {dst}:{dport} negotiated {version or 'unknown'} "
                                f"with certificate status '{validation}'."
                            ),
                            remediation=(
                                "Disable SSL/TLS < 1.2 and install valid trusted certificates."
                            ),
                        )
                    )

        if not any((conn_log.exists(), http_log.exists(), ssl_log.exists())):
            notes.append("No Zeek connection/HTTP/TLS logs emitted for captured traffic.")
        return ParsedScannerResult(findings=findings, coverage_notes=notes)
