"""Worker hardware gatekeeping, ephemeral isolation directories, and path safety."""

import platform
import re
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psutil
from pydantic import BaseModel

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


class WorkerCapabilities(BaseModel):
    os_family: str
    total_ram_gb: float
    zeek_available: bool
    emba_available: bool
    emba_hardware_ok: bool
    binwalk_available: bool
    notes: list[str] = []


def get_system_ram_gb() -> float:
    """Return physical system memory in GiB."""
    return round(psutil.virtual_memory().total / (1024**3), 2)


def check_emba_hardware_gate(min_ram_gb: float = 15.5) -> tuple[bool, float]:
    """Verify minimum ~16 GB RAM requirement for safe EMBA execution."""
    ram_gb = get_system_ram_gb()
    return ram_gb >= min_ram_gb, ram_gb


def sanitise_upload_name(raw_filename: str, fallback: str = "upload.bin") -> str:
    """Strip directory traversal components and unsafe characters from uploaded filenames."""
    base = Path(raw_filename).name
    clean = _SAFE_NAME_RE.sub("_", base).strip("._")
    return clean or fallback


@contextmanager
def isolated_job_workdir(prefix: str = "worker_job_") -> Iterator[Path]:
    """Create and tear down an isolated per-job temporary working directory."""
    workdir = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield workdir
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def current_os_family() -> str:
    return platform.system().lower()
