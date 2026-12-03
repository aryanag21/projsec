"""Common cross-platform collector contracts and baseline drift engine."""

import hashlib
import json
import socket
from abc import ABC, abstractmethod
from typing import Any

import psutil
from pydantic import BaseModel, Field


class InterfaceInfo(BaseModel):
    name: str
    addresses: list[str] = Field(default_factory=list)
    is_up: bool = True


class ListeningSocketInfo(BaseModel):
    protocol: str
    address: str
    port: int
    process_name: str | None = None


class FirewallStatusInfo(BaseModel):
    enabled: bool
    profiles: dict[str, bool] = Field(default_factory=dict)
    permissive_rules: list[str] = Field(default_factory=list)
    raw_summary: str = ""


class InstalledSoftwareItem(BaseModel):
    name: str
    version: str
    ecosystem: str  # windows_app | windows_hotfix | deb | rpm
    publisher: str | None = None


class HostAuditSnapshot(BaseModel):
    os_family: str
    os_name: str
    os_version: str
    hostname: str
    interfaces: list[InterfaceInfo] = Field(default_factory=list)
    listening_sockets: list[ListeningSocketInfo] = Field(default_factory=list)
    firewall: FirewallStatusInfo
    security_settings: dict[str, str] = Field(default_factory=dict)
    installed_software: list[InstalledSoftwareItem] = Field(default_factory=list)

    def canonical_config_dict(self) -> dict[str, Any]:
        """Return deterministic config dictionary used for baseline hashing and drift diffs."""
        return {
            "firewall_enabled": self.firewall.enabled,
            "firewall_profiles": dict(sorted(self.firewall.profiles.items())),
            "permissive_rules": sorted(self.firewall.permissive_rules),
            "security_settings": dict(sorted(self.security_settings.items())),
            "listening_ports": sorted(
                f"{s.protocol}:{s.address}:{s.port}" for s in self.listening_sockets
            ),
        }

    def config_hash(self) -> str:
        raw = json.dumps(self.canonical_config_dict(), sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ConfigDriftItem(BaseModel):
    setting_key: str
    baseline_value: Any
    current_value: Any


def compute_baseline_diff(
    baseline: dict[str, Any], current: dict[str, Any]
) -> list[ConfigDriftItem]:
    """Compare an approved configuration baseline against the current collected state."""
    drifts: list[ConfigDriftItem] = []
    all_keys = sorted(set(baseline.keys()) | set(current.keys()))
    for key in all_keys:
        b_val = baseline.get(key)
        c_val = current.get(key)
        if b_val != c_val:
            drifts.append(
                ConfigDriftItem(
                    setting_key=key,
                    baseline_value=b_val,
                    current_value=c_val,
                )
            )
    return drifts


class PlatformCollector(ABC):
    """OS-specific read-only collector interface shared by Linux and Windows editions."""

    os_family: str

    @abstractmethod
    def collect_snapshot(self, *, max_software: int = 500) -> HostAuditSnapshot:
        """Collect read-only OS, network, firewall, service, and package inventory."""

    @abstractmethod
    def check_capture_prerequisites(self) -> dict[str, Any]:
        """Verify OS packet capture driver/capabilities (Npcap on Windows, libpcap on Linux)."""


def collect_interfaces() -> list[InterfaceInfo]:
    """Enumerate local host network interfaces and bound addresses using psutil."""
    stats = psutil.net_if_stats()
    result: list[InterfaceInfo] = []
    for iface, addrs in psutil.net_if_addrs().items():
        ip_list = [a.address for a in addrs if a.address]
        is_up = bool(stats[iface].isup) if iface in stats else True
        result.append(InterfaceInfo(name=iface, addresses=ip_list, is_up=is_up))
    return result


def collect_listening_sockets() -> list[ListeningSocketInfo]:
    """Collect active listening TCP/UDP sockets via psutil."""
    result: list[ListeningSocketInfo] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return result

    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        addr = str(c.laddr.ip)
        port = int(c.laddr.port)
        key = (proto, addr, port)
        if key in seen:
            continue
        seen.add(key)
        proc_name = None
        if c.pid:
            try:
                proc_name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = None
        result.append(
            ListeningSocketInfo(
                protocol=proto, address=addr, port=port, process_name=proc_name
            )
        )
    return result
