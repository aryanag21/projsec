"""Base ScannerAdapter contract and safe subprocess execution with OS isolation."""

import asyncio
import os
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shared.contracts.scanner import (
    ParsedScannerResult,
    ScanTaskRequest,
    ToolHealthStatus,
)
from shared.schemas.enums import AssetType, ScanMode


@dataclass(frozen=True, slots=True)
class SubprocessResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool


class ScannerAdapter(ABC):
    """Unified interface implemented by every external security scanner integration."""

    name: str
    supported_asset_types: frozenset[AssetType]
    supported_scan_modes: frozenset[ScanMode]
    requires_linux_worker_on_windows: bool = False
    default_timeout_seconds: int = 300

    @abstractmethod
    def check_availability(self) -> ToolHealthStatus:
        """Inspect binary/runtime availability, version, and offline DB status."""

    @abstractmethod
    def build_command(self, request: ScanTaskRequest, workdir: Path) -> list[str]:
        """Build an argument vector for shell=False execution (no shell interpolation)."""

    @abstractmethod
    def parse_output(
        self, request: ScanTaskRequest, workdir: Path, result: SubprocessResult
    ) -> ParsedScannerResult:
        """Parse scanner output files strictly as untrusted data."""

    async def execute(
        self,
        request: ScanTaskRequest,
        *,
        base_temp_dir: Path | None = None,
        timeout_seconds: int | None = None,
    ) -> tuple[SubprocessResult, ParsedScannerResult]:
        """Run the scanner inside an ephemeral sandbox directory and parse its output."""
        timeout = timeout_seconds or self.default_timeout_seconds
        workdir = Path(
            tempfile.mkdtemp(
                prefix=f"scan_{self.name}_{request.task_id[:8]}_",
                dir=str(base_temp_dir) if base_temp_dir else None,
            )
        )
        try:
            argv = self.build_command(request, workdir)
            proc_result = await run_isolated_subprocess(
                argv, cwd=workdir, timeout_seconds=timeout
            )
            parsed = self.parse_output(request, workdir, proc_result)
            return proc_result, parsed
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


async def run_isolated_subprocess(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: int = 300,
    env_overrides: dict[str, str] | None = None,
) -> SubprocessResult:
    """Execute a subprocess with shell=False, timeout, and Windows/POSIX tree kill."""
    if not argv:
        raise ValueError("Command argument list must not be empty.")

    safe_env: dict[str, str] = {}
    env_allowlist = (
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
    )
    for key in env_allowlist:
        val = os.environ.get(key)
        if val is not None:
            safe_env[key] = val
    if env_overrides:
        safe_env.update(env_overrides)

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=safe_env,
        creationflags=creationflags,
    )

    timed_out = False
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError:
        timed_out = True
        await _terminate_process_tree(proc)
        stdout_b, stderr_b = await proc.communicate()
    except asyncio.CancelledError:
        await _terminate_process_tree(proc)
        try:
            await asyncio.wait_for(proc.communicate(), timeout=2)
        except (TimeoutError, OSError):
            pass
        raise
    finally:
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            transport.close()
        await asyncio.sleep(0)

    max_bytes = 2 * 1024 * 1024  # Cap captured stdio to 2 MiB to prevent memory exhaustion
    stdout = stdout_b[:max_bytes].decode("utf-8", errors="replace")
    stderr = stderr_b[:max_bytes].decode("utf-8", errors="replace")
    exit_code = proc.returncode if proc.returncode is not None else -1
    return SubprocessResult(
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
    )


async def _terminate_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Terminate a timed-out subprocess and any children cleanly on Windows/POSIX."""
    try:
        if os.name == "nt" and proc.pid:
            # Best-effort taskkill /T /F so Windows child tools don't linger
            killer: Any = await asyncio.create_subprocess_exec(
                "taskkill",
                "/F",
                "/T",
                "/PID",
                str(proc.pid),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=5)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
