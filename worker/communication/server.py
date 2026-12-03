"""Authenticated FastAPI server for the Controlled Linux Analysis Worker."""

import hmac
import os
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile, status

from shared.contracts.scanner import ParsedScannerResult
from worker.isolation.sandbox import (
    WorkerCapabilities,
    isolated_job_workdir,
    sanitise_upload_name,
)
from worker.jobs.runner import WorkerJobRunner

_MAX_PCAP_BYTES = 200 * 1024 * 1024
_MAX_FW_BYTES = 256 * 1024 * 1024


def create_worker_app(*, auth_token: str, runner: WorkerJobRunner | None = None) -> FastAPI:
    """Create the isolated Linux Analysis Worker HTTP API."""
    if len(auth_token) < 16:
        raise ValueError("Worker auth_token must be at least 16 characters.")

    job_runner = runner or WorkerJobRunner()

    def verify_worker_token(
        x_worker_token: Annotated[str | None, Header()] = None,
    ) -> None:
        if x_worker_token is None or not hmac.compare_digest(x_worker_token, auth_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing worker authentication token.",
            )

    worker_app = FastAPI(
        title="SecPlatform Linux Analysis Worker",
        version="0.1.0",
        dependencies=[Depends(verify_worker_token)],
    )

    @worker_app.get("/health", response_model=WorkerCapabilities)
    async def health() -> WorkerCapabilities:
        return job_runner.capabilities()

    @worker_app.post("/jobs/zeek-pcap", response_model=ParsedScannerResult)
    async def analyze_pcap(
        file: Annotated[UploadFile, File(...)],
        environment_id: Annotated[str, Form()] = "default",
    ) -> ParsedScannerResult:
        data = await file.read(_MAX_PCAP_BYTES + 1)
        if not data or len(data) > _MAX_PCAP_BYTES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="PCAP payload empty or exceeds 200 MiB ceiling.",
            )
        safe_name = sanitise_upload_name(file.filename or "capture.pcap", "capture.pcap")
        with isolated_job_workdir("zeek_pcap_") as workdir:
            pcap_file = workdir / safe_name
            pcap_file.write_bytes(data)
            return await job_runner.run_zeek_pcap(pcap_file, environment_id=environment_id)

    @worker_app.post("/jobs/firmware", response_model=ParsedScannerResult)
    async def analyze_firmware(
        file: Annotated[UploadFile, File(...)],
        environment_id: Annotated[str, Form()] = "default",
        prefer_emba: Annotated[bool, Form()] = True,
    ) -> ParsedScannerResult:
        data = await file.read(_MAX_FW_BYTES + 1)
        if not data or len(data) > _MAX_FW_BYTES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Firmware payload empty or exceeds 256 MiB ceiling.",
            )
        safe_name = sanitise_upload_name(file.filename or "firmware.bin", "firmware.bin")
        with isolated_job_workdir("firmware_") as workdir:
            fw_file = workdir / safe_name
            fw_file.write_bytes(data)
            return await job_runner.run_firmware(
                fw_file, environment_id=environment_id, prefer_emba=prefer_emba
            )

    return worker_app


def create_worker_app_from_env() -> FastAPI:
    """Systemd/Uvicorn --factory entrypoint reading SECPLATFORM_WORKER_TOKEN from env."""
    token = os.environ.get("SECPLATFORM_WORKER_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError(
            "SECPLATFORM_WORKER_TOKEN environment variable (>= 16 chars) is required."
        )
    return create_worker_app(auth_token=token)
