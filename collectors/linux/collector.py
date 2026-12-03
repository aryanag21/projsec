"""Linux read-only OS, procfs, nftables/iptables firewall, and package collector."""

import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

from collectors.common.base import (
    FirewallStatusInfo,
    HostAuditSnapshot,
    InstalledSoftwareItem,
    PlatformCollector,
    collect_interfaces,
    collect_listening_sockets,
)


class LinuxCollector(PlatformCollector):
    """Collects Linux system state via procfs, netlink/psutil, nft/iptables, and dpkg/rpm."""

    os_family = "linux"

    def collect_snapshot(self, *, max_software: int = 500) -> HostAuditSnapshot:
        os_name, os_ver = _read_os_release()
        return HostAuditSnapshot(
            os_family="linux",
            os_name=os_name,
            os_version=os_ver,
            hostname=socket.gethostname(),
            interfaces=collect_interfaces(),
            listening_sockets=collect_listening_sockets(),
            firewall=self._collect_firewall_status(),
            security_settings=self._collect_sysctl_settings(),
            installed_software=self._collect_packages(limit=max_software),
        )

    def check_capture_prerequisites(self) -> dict[str, Any]:
        dumpcap = shutil.which("dumpcap")
        tcpdump = shutil.which("tcpdump")
        zeek = shutil.which("zeek")
        nmap = shutil.which("nmap")
        return {
            "os": "linux",
            "libpcap_tools_installed": bool(dumpcap or tcpdump),
            "zeek_installed": bool(zeek),
            "nmap_installed": bool(nmap),
            "wizard_required": not bool(nmap),
        }

    def _collect_firewall_status(self) -> FirewallStatusInfo:
        if os.name == "nt":
            return FirewallStatusInfo(enabled=False, raw_summary="Not running on Linux.")

        nft = shutil.which("nft")
        if nft:
            try:
                proc = subprocess.run(  # noqa: S603
                    [nft, "list", "ruleset"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                has_rules = bool(proc.stdout.strip())
                permissive = (
                    []
                    if has_rules
                    else ["No active nftables firewall ruleset detected."]
                )
                return FirewallStatusInfo(
                    enabled=has_rules,
                    profiles={"nftables": has_rules},
                    permissive_rules=permissive,
                    raw_summary=proc.stdout[:1000],
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
        return FirewallStatusInfo(
            enabled=False,
            profiles={"firewall": False},
            permissive_rules=[
                "Unable to verify active Linux firewall rules without CAP_NET_ADMIN."
            ],
        )

    def _collect_sysctl_settings(self) -> dict[str, str]:
        keys = {
            "net.ipv4.ip_forward": Path("/proc/sys/net/ipv4/ip_forward"),
            "kernel.randomize_va_space": Path("/proc/sys/kernel/randomize_va_space"),
            "net.ipv4.conf.all.accept_redirects": Path(
                "/proc/sys/net/ipv4/conf/all/accept_redirects"
            ),
        }
        out: dict[str, str] = {}
        for label, path in keys.items():
            if path.exists():
                try:
                    out[label] = path.read_text(encoding="utf-8").strip()
                except OSError:
                    out[label] = "unreadable"
        return out

    def _collect_packages(self, *, limit: int = 500) -> list[InstalledSoftwareItem]:
        if os.name == "nt":
            return []
        dpkg = shutil.which("dpkg-query")
        if dpkg:
            try:
                proc = subprocess.run(  # noqa: S603
                    [dpkg, "-W", "-f=${Package}\t${Version}\n"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                return _parse_tab_packages(proc.stdout, ecosystem="deb", limit=limit)
            except (OSError, subprocess.TimeoutExpired):
                return []

        rpm = shutil.which("rpm")
        if rpm:
            try:
                proc = subprocess.run(  # noqa: S603
                    [rpm, "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                return _parse_tab_packages(proc.stdout, ecosystem="rpm", limit=limit)
            except (OSError, subprocess.TimeoutExpired):
                return []
        return []


def _parse_tab_packages(stdout: str, *, ecosystem: str, limit: int) -> list[InstalledSoftwareItem]:
    items: list[InstalledSoftwareItem] = []
    for line in stdout.splitlines()[:limit]:
        if "\t" in line:
            name, ver = line.split("\t", 1)
            items.append(InstalledSoftwareItem(name=name, version=ver, ecosystem=ecosystem))
    return items


def _read_os_release() -> tuple[str, str]:
    path = Path("/etc/os-release")
    if not path.exists():
        return "Linux", platform.release()
    data: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"')
    return data.get("NAME", "Linux"), data.get("VERSION_ID", platform.release())
