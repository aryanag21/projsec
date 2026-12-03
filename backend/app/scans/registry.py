"""Registry of ScannerAdapters with availability checks and category routing."""

from pathlib import Path

from app.core.config import Settings
from scanners.base.adapter import ScannerAdapter
from scanners.base.mock_adapter import MockScannerAdapter
from scanners.checkov.adapter import CheckovAdapter, has_non_container_iac
from scanners.firmware.adapter import BinwalkAdapter, EmbaAdapter
from scanners.gitleaks.adapter import GitleaksAdapter
from scanners.nmap.adapter import NmapAdapter
from scanners.nuclei.adapter import NucleiAdapter
from scanners.semgrep.adapter import SemgrepAdapter
from scanners.trivy.adapter import TrivyAdapter
from scanners.trivy.syft_adapter import SyftAdapter
from scanners.zap.adapter import ZapAdapter
from scanners.zeek.adapter import ZeekAdapter
from shared.contracts.scanner import ToolHealthStatus
from shared.schemas.enums import AssetType, SASTProfile, ScanMode


class ToolRegistry:
    """Central registry mapping tool names to ScannerAdapter implementations."""

    def __init__(
        self, *, settings: Settings | None = None, include_mock: bool = False
    ) -> None:
        self._adapters: dict[str, ScannerAdapter] = {}
        extra_dirs: list[Path] = []
        if settings and settings.tools_dir:
            extra_dirs.append(settings.tools_dir)
        trivy_cache = (
            settings.trivy_cache_dir
            if settings and settings.trivy_cache_dir
            else (settings.intel_dir / "trivy-cache" if settings else None)
        )
        sast_profile = settings.sast_profile if settings else SASTProfile.SEMGREP_OPEN_RULES
        sast_rules = settings.sast_rules_dir if settings else None
        nuclei_tpls = settings.nuclei_templates_dir if settings else None
        worker_url = settings.linux_worker_url if settings else None

        self.register(GitleaksAdapter(extra_bin_dirs=extra_dirs))
        self.register(NmapAdapter(extra_bin_dirs=extra_dirs or None))
        self.register(TrivyAdapter(extra_bin_dirs=extra_dirs, cache_dir=trivy_cache))
        if settings and settings.enable_syft_fallback:
            self.register(SyftAdapter(extra_bin_dirs=extra_dirs))
        self.register(
            SemgrepAdapter(
                sast_profile=sast_profile,
                rules_dir=sast_rules,
                extra_bin_dirs=extra_dirs,
            )
        )
        self.register(NucleiAdapter(templates_dir=nuclei_tpls, extra_bin_dirs=extra_dirs))
        self.register(ZapAdapter(extra_bin_dirs=extra_dirs or None))
        self.register(CheckovAdapter(extra_bin_dirs=extra_dirs))
        self.register(ZeekAdapter(extra_bin_dirs=extra_dirs, linux_worker_url=worker_url))
        self.register(EmbaAdapter(extra_bin_dirs=extra_dirs, linux_worker_url=worker_url))
        self.register(BinwalkAdapter(extra_bin_dirs=extra_dirs))
        if include_mock:
            self.register(MockScannerAdapter())

    def register(self, adapter: ScannerAdapter) -> None:
        self._adapters[adapter.name] = adapter

    def get(self, tool_name: str) -> ScannerAdapter | None:
        return self._adapters.get(tool_name)

    def list_adapters(self) -> list[ScannerAdapter]:
        return list(self._adapters.values())

    def check_all(self) -> list[ToolHealthStatus]:
        return [adapter.check_availability() for adapter in self._adapters.values()]

    def select_tools_for_request(
        self,
        *,
        scan_category: str,
        asset_type: AssetType,
        scan_mode: ScanMode,
        target_value: str | None = None,
        requested_tools: list[str] | None = None,
    ) -> list[str]:
        """Select appropriate non-redundant tools matching category, asset type, and mode."""
        if requested_tools:
            return requested_tools

        if scan_category == "firmware":
            emba = self._adapters.get("emba")
            if emba is not None and emba.check_availability().available:
                return ["emba"]
            return ["binwalk"]

        if scan_category == "iac" and target_value:
            target_path = Path(target_value)
            if target_path.exists() and not has_non_container_iac(target_path):
                # Fall back to Trivy for Dockerfiles / non-Terraform/K8s repos
                return ["trivy"]
            return ["checkov"]

        category_defaults: dict[str, list[str]] = {
            "secrets": ["gitleaks"],
            "network_discovery": ["nmap"],
            "network_vuln": ["nuclei"],
            "dependencies": ["trivy"],
            "container": ["trivy"],
            "sast": ["semgrep"],
            "iac": ["checkov"],
            "api": ["nuclei", "zap"],
            "traffic": ["zeek"],
            "mock": ["mock_scanner"],
        }
        candidates = category_defaults.get(scan_category, [])
        selected: list[str] = []
        for tool_name in candidates:
            adapter = self._adapters.get(tool_name)
            if adapter is None:
                selected.append(tool_name)
                continue
            if asset_type in adapter.supported_asset_types and (
                scan_mode in adapter.supported_scan_modes
            ):
                selected.append(tool_name)
        return selected or candidates
