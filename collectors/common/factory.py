"""Factory and host-audit finding converter shared across Windows and Linux."""

import os

from collectors.common.base import HostAuditSnapshot, PlatformCollector, compute_baseline_diff
from collectors.linux.collector import LinuxCollector
from collectors.windows.collector import WindowsCollector
from shared.contracts.scanner import RawFindingRecord
from shared.schemas.enums import ConfidenceTier, Severity
from shared.schemas.finding import FindingLocation


def get_platform_collector() -> PlatformCollector:
    """Return the native PlatformCollector for the host operating system."""
    if os.name == "nt":
        return WindowsCollector()
    return LinuxCollector()


def snapshot_to_findings(
    snapshot: HostAuditSnapshot,
    *,
    approved_baseline: dict[str, object] | None = None,
) -> list[RawFindingRecord]:
    """Convert host firewall checks, insecure OS defaults, and baseline drift into findings."""
    findings: list[RawFindingRecord] = []

    if not snapshot.firewall.enabled or snapshot.firewall.permissive_rules:
        for rule_note in snapshot.firewall.permissive_rules or ["Host firewall is disabled."]:
            findings.append(
                RawFindingRecord(
                    title=f"Host Firewall Weakness on {snapshot.hostname}",
                    category="firewall_misconfig",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.CONFIRMED,
                    confidence_score=0.95,
                    source_scanner="host_collector",
                    vuln_identifiers=["CWE-284"],
                    location=FindingLocation(
                        type="config_key",
                        config_type="firewall",
                        setting_key=rule_note[:80],
                    ),
                    evidence_type="config_issue",
                    evidence_summary=rule_note,
                    evidence_payload={"profiles": snapshot.firewall.profiles},
                    description=rule_note,
                    remediation="Enable all host firewall profiles and restrict inbound access.",
                )
            )

    if snapshot.security_settings.get("uac_enable_lua") == "0":
        findings.append(
            RawFindingRecord(
                title=f"Windows UAC Disabled on {snapshot.hostname}",
                category="os_misconfig",
                severity=Severity.HIGH,
                confidence_tier=ConfidenceTier.CONFIRMED,
                confidence_score=0.95,
                source_scanner="host_collector",
                vuln_identifiers=["CWE-250"],
                location=FindingLocation(
                    type="config_key",
                    config_type="os_sysctl",
                    setting_key="uac_enable_lua",
                ),
                evidence_type="config_issue",
                evidence_summary="Registry EnableLUA=0",
                evidence_payload={"uac_enable_lua": "0"},
                description="User Account Control (EnableLUA) is disabled on this Windows host.",
                remediation="Set EnableLUA=1 in Windows Registry Policies\\System.",
            )
        )

    if snapshot.security_settings.get("smb1_enabled") == "1":
        findings.append(
            RawFindingRecord(
                title=f"Legacy SMBv1 Enabled on {snapshot.hostname}",
                category="os_misconfig",
                severity=Severity.HIGH,
                confidence_tier=ConfidenceTier.CONFIRMED,
                confidence_score=0.95,
                source_scanner="host_collector",
                vuln_identifiers=["CWE-327"],
                location=FindingLocation(
                    type="config_key",
                    config_type="os_sysctl",
                    setting_key="smb1_enabled",
                ),
                evidence_type="config_issue",
                evidence_summary="Registry LanmanServer SMB1=1",
                evidence_payload={"smb1_enabled": "1"},
                description="Insecure legacy SMBv1 protocol is enabled on this Windows host.",
                remediation=(
                    "Disable SMBv1 via Set-SmbServerConfiguration -EnableSMB1Protocol $false."
                ),
            )
        )

    if snapshot.security_settings.get("kernel.randomize_va_space") == "0":
        findings.append(
            RawFindingRecord(
                title=f"ASLR Disabled on {snapshot.hostname}",
                category="os_misconfig",
                severity=Severity.HIGH,
                confidence_tier=ConfidenceTier.CONFIRMED,
                confidence_score=0.95,
                source_scanner="host_collector",
                vuln_identifiers=["CWE-119"],
                location=FindingLocation(
                    type="config_key",
                    config_type="os_sysctl",
                    setting_key="kernel.randomize_va_space",
                ),
                evidence_type="config_issue",
                evidence_summary="sysctl kernel.randomize_va_space=0",
                evidence_payload={"kernel.randomize_va_space": "0"},
                description="Kernel Address Space Layout Randomisation (ASLR) is disabled.",
                remediation="Set kernel.randomize_va_space = 2 in /etc/sysctl.conf.",
            )
        )

    if approved_baseline is not None:
        drifts = compute_baseline_diff(approved_baseline, snapshot.canonical_config_dict())
        for drift in drifts:
            findings.append(
                RawFindingRecord(
                    title=f"Configuration Drift Detected: {drift.setting_key}",
                    category="config_drift",
                    severity=Severity.MEDIUM,
                    confidence_tier=ConfidenceTier.CONFIRMED,
                    confidence_score=0.95,
                    source_scanner="host_collector",
                    location=FindingLocation(
                        type="config_key",
                        config_type="os_sysctl",
                        setting_key=drift.setting_key,
                    ),
                    evidence_type="config_diff",
                    evidence_summary=(
                        f"Setting '{drift.setting_key}' drifted from approved baseline."
                    ),
                    evidence_payload={
                        "setting_key": drift.setting_key,
                        "expected": drift.baseline_value,
                        "actual": drift.current_value,
                    },
                    description=(
                        f"Host configuration '{drift.setting_key}' changed from approved "
                        f"baseline value {drift.baseline_value!r} to {drift.current_value!r}."
                    ),
                    remediation=(
                        "Review unauthorised host configuration change and restore baseline."
                    ),
                )
            )

    return findings
