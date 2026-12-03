"""Windows read-only OS, Registry software/HotFix, Windows Firewall, and Npcap collector."""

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

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]


class WindowsCollector(PlatformCollector):
    """Collects Windows system state using native psutil, winreg, and read-only PowerShell."""

    os_family = "windows"

    def collect_snapshot(self, *, max_software: int = 500) -> HostAuditSnapshot:
        interfaces = collect_interfaces()
        sockets = collect_listening_sockets()
        firewall = self._collect_firewall_status()
        software = self._collect_installed_software(limit=max_software)
        sec_settings = self._collect_windows_security_settings()

        return HostAuditSnapshot(
            os_family="windows",
            os_name="Windows",
            os_version=platform.version(),
            hostname=socket.gethostname(),
            interfaces=interfaces,
            listening_sockets=sockets,
            firewall=firewall,
            security_settings=sec_settings,
            installed_software=software,
        )

    def check_capture_prerequisites(self) -> dict[str, Any]:
        """Detect Npcap driver, Nmap installation, and dumpcap capture availability."""
        sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        npcap_dll = sys32 / "Npcap" / "wpcap.dll"
        npcap_dir = Path(r"C:\Program Files\Npcap")
        npcap_installed = npcap_dll.exists() or npcap_dir.exists()

        nmap_exe = shutil.which("nmap") or (
            r"C:\Program Files (x86)\Nmap\nmap.exe"
            if Path(r"C:\Program Files (x86)\Nmap\nmap.exe").exists()
            else None
        )
        dumpcap_exe = shutil.which("dumpcap") or (
            r"C:\Program Files\Wireshark\dumpcap.exe"
            if Path(r"C:\Program Files\Wireshark\dumpcap.exe").exists()
            else None
        )

        return {
            "os": "windows",
            "npcap_installed": npcap_installed,
            "nmap_installed": nmap_exe is not None,
            "nmap_path": nmap_exe,
            "dumpcap_installed": dumpcap_exe is not None,
            "dumpcap_path": dumpcap_exe,
            "wizard_required": not (npcap_installed and nmap_exe is not None),
        }

    def _collect_firewall_status(self) -> FirewallStatusInfo:
        """Query Windows Defender Firewall profiles via read-only netsh/PowerShell."""
        if os.name != "nt":
            return FirewallStatusInfo(enabled=False, raw_summary="Not running on Windows.")

        profiles: dict[str, bool] = {}
        try:
            proc = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            current_profile = "unknown"
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if "Profile Settings:" in stripped:
                    current_profile = stripped.split()[0].lower()
                elif stripped.startswith("State"):
                    is_on = "ON" in stripped.upper()
                    profiles[current_profile] = is_on
            enabled = bool(profiles) and all(profiles.values())
            permissive: list[str] = []
            for pname, active in profiles.items():
                if not active:
                    permissive.append(f"Windows Firewall '{pname}' profile is disabled.")
            return FirewallStatusInfo(
                enabled=enabled,
                profiles=profiles,
                permissive_rules=permissive,
                raw_summary=proc.stdout[:1000],
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return FirewallStatusInfo(enabled=False, raw_summary=f"Firewall query failed: {exc}")

    def _collect_installed_software(self, *, limit: int = 500) -> list[InstalledSoftwareItem]:
        """Read installed applications directly from Windows Registry Uninstall keys."""
        if os.name != "nt" or winreg is None:
            return []

        items: list[InstalledSoftwareItem] = []
        seen: set[tuple[str, str]] = set()
        reg_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]

        for hive, subkey in reg_paths:
            try:
                key = winreg.OpenKey(hive, subkey)
            except OSError:
                continue
            with key:
                idx = 0
                while len(items) < limit:
                    try:
                        sub_name = winreg.EnumKey(key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(key, sub_name) as app_key:
                            name = _reg_str(app_key, "DisplayName")
                            if not name:
                                continue
                            version = _reg_str(app_key, "DisplayVersion") or "unknown"
                            publisher = _reg_str(app_key, "Publisher")
                            pair = (name, version)
                            if pair not in seen:
                                seen.add(pair)
                                items.append(
                                    InstalledSoftwareItem(
                                        name=name,
                                        version=version,
                                        ecosystem="windows_app",
                                        publisher=publisher,
                                    )
                                )
                    except OSError:
                        continue
        return items

    def _collect_windows_security_settings(self) -> dict[str, str]:
        """Read select read-only Windows baseline settings from Registry."""
        if os.name != "nt" or winreg is None:
            return {}

        settings: dict[str, str] = {}
        # UAC EnableLUA check
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            ) as sys_key:
                val, _ = winreg.QueryValueEx(sys_key, "EnableLUA")
                settings["uac_enable_lua"] = str(val)
        except OSError:
            settings["uac_enable_lua"] = "unknown"

        # SMBv1 protocol registry state
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            ) as smb_key:
                val, _ = winreg.QueryValueEx(smb_key, "SMB1")
                settings["smb1_enabled"] = str(val)
        except OSError:
            settings["smb1_enabled"] = "default_disabled_or_unset"

        return settings


def _reg_str(key: Any, value_name: str) -> str | None:
    if winreg is None:
        return None
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        return str(val).strip() if val else None
    except OSError:
        return None
