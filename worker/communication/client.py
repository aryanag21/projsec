"""Client bridge used by Windows deployments to talk to a Controlled Linux Analysis Worker."""

from pathlib import Path

import httpx

from shared.contracts.scanner import ParsedScannerResult
from worker.isolation.sandbox import WorkerCapabilities


class LinuxWorkerClient:
    """Dispatches bounded PCAP & firmware jobs to an authenticated Linux worker."""

    def __init__(
        self,
        *,
        base_url: str,
        auth_token: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._auth_token = auth_token
        self._transport = transport
        self._timeout = timeout_seconds

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base_url,
            headers={"X-Worker-Token": self._auth_token},
            transport=self._transport,
            timeout=self._timeout,
        )

    async def check_health(self) -> WorkerCapabilities:
        async with self._client() as client:
            resp = await client.get("/health")
            resp.raise_for_status()
            return WorkerCapabilities.model_validate(resp.json())

    async def submit_zeek_pcap(
        self, pcap_path: Path, *, environment_id: str
    ) -> ParsedScannerResult:
        async with self._client() as client:
            with pcap_path.open("rb") as fh:
                resp = await client.post(
                    "/jobs/zeek-pcap",
                    data={"environment_id": environment_id},
                    files={"file": (pcap_path.name, fh, "application/vnd.tcpdump.pcap")},
                )
            resp.raise_for_status()
            return ParsedScannerResult.model_validate(resp.json())

    async def submit_firmware(
        self, firmware_path: Path, *, environment_id: str, prefer_emba: bool = True
    ) -> ParsedScannerResult:
        async with self._client() as client:
            with firmware_path.open("rb") as fh:
                resp = await client.post(
                    "/jobs/firmware",
                    data={
                        "environment_id": environment_id,
                        "prefer_emba": "true" if prefer_emba else "false",
                    },
                    files={"file": (firmware_path.name, fh, "application/octet-stream")},
                )
            resp.raise_for_status()
            return ParsedScannerResult.model_validate(resp.json())
