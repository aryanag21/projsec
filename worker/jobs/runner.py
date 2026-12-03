"""Linux Analysis Worker job execution for Zeek offline PCAP and EMBA/Binwalk firmware."""

from pathlib import Path

from scanners.base.adapter import ScannerAdapter
from scanners.firmware.adapter import BinwalkAdapter, EmbaAdapter
from scanners.zeek.adapter import ZeekAdapter
from shared.contracts.scanner import ParsedScannerResult, ScanTaskRequest
from shared.schemas.enums import AssetType, ScanMode, ScopeTargetType
from worker.isolation.sandbox import (
    WorkerCapabilities,
    check_emba_hardware_gate,
    current_os_family,
)


class WorkerJobRunner:
    """Executes offline Zeek PCAP and static firmware jobs in isolated worker dirs."""

    def __init__(
        self,
        *,
        zeek_adapter: ScannerAdapter | None = None,
        emba_adapter: ScannerAdapter | None = None,
        binwalk_adapter: ScannerAdapter | None = None,
    ) -> None:
        self._zeek = zeek_adapter or ZeekAdapter()
        self._emba = emba_adapter or EmbaAdapter()
        self._binwalk = binwalk_adapter or BinwalkAdapter()

    def capabilities(self) -> WorkerCapabilities:
        zeek_ok = self._zeek.check_availability().available
        emba_ok = self._emba.check_availability().available
        binwalk_ok = self._binwalk.check_availability().available
        ram_ok, ram_gb = check_emba_hardware_gate()
        notes: list[str] = []
        if not ram_ok:
            notes.append(f"Host RAM {ram_gb} GiB < 16 GiB EMBA minimum; Binwalk fallback advised.")
        return WorkerCapabilities(
            os_family=current_os_family(),
            total_ram_gb=ram_gb,
            zeek_available=zeek_ok,
            emba_available=emba_ok,
            emba_hardware_ok=ram_ok,
            binwalk_available=binwalk_ok,
            notes=notes,
        )

    async def run_zeek_pcap(self, pcap_path: Path, *, environment_id: str) -> ParsedScannerResult:
        req = ScanTaskRequest(
            task_id="worker-zeek",
            scan_id="worker-zeek",
            environment_id=environment_id,
            asset_id="worker-pcap",
            asset_type=AssetType.NETWORK_ZONE,
            target_type=ScopeTargetType.NIC_INTERFACE,
            target_value="offline-pcap",
            scan_mode=ScanMode.PASSIVE,
            options={"pcap_path": str(pcap_path)},
        )
        proc_res, parsed = await self._zeek.execute(req)
        if proc_res.timed_out:
            raise TimeoutError("Worker Zeek PCAP job timed out.")
        return parsed

    async def run_firmware(
        self, firmware_path: Path, *, environment_id: str, prefer_emba: bool = True
    ) -> ParsedScannerResult:
        ram_ok, _ = check_emba_hardware_gate()
        use_emba = prefer_emba and ram_ok and self._emba.check_availability().available
        adapter = self._emba if use_emba else self._binwalk

        req = ScanTaskRequest(
            task_id=f"worker-{adapter.name}",
            scan_id=f"worker-{adapter.name}",
            environment_id=environment_id,
            asset_id="worker-firmware",
            asset_type=AssetType.FIRMWARE_IMAGE,
            target_type=ScopeTargetType.FIRMWARE_HASH,
            target_value=str(firmware_path),
            scan_mode=ScanMode.PASSIVE,
            options={"extract": adapter.name == "binwalk"},
        )
        proc_res, parsed = await adapter.execute(req)
        if proc_res.timed_out:
            raise TimeoutError(f"Worker firmware job ({adapter.name}) timed out.")
        if not use_emba and prefer_emba:
            parsed.coverage_notes.append(
                "Used Binwalk static fallback because EMBA or "
                ">=16 GiB RAM requirement was unavailable."
            )
        return parsed
