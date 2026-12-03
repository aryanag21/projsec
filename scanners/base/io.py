"""Shared binary lookup, bounded untrusted file parsing, and severity mapping."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from shared.schemas.enums import Severity

_DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # 50 MiB cap for untrusted scanner outputs
_DEFAULT_MAX_RECORDS = 50_000


def resolve_binary(candidates: list[str], extra_dirs: list[Path] | None = None) -> str | None:
    """Locate an executable in explicit directories first, then system PATH."""
    win_exts = (".exe", ".bat", ".cmd") if os.name == "nt" else ()
    for folder in extra_dirs or []:
        for candidate in candidates:
            direct = folder / candidate
            if direct.is_file():
                return str(direct)
            for ext in win_exts:
                if not candidate.lower().endswith(ext):
                    win_direct = folder / f"{candidate}{ext}"
                    if win_direct.is_file():
                        return str(win_direct)
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def probe_binary_version(binary_path: str, version_args: list[str] | None = None) -> str | None:
    """Safely query a scanner binary version with shell=False and a short timeout."""
    args = version_args or ["--version"]
    try:
        proc = subprocess.run(  # noqa: S603
            [binary_path, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        output = (proc.stdout or proc.stderr or "").strip()
        if not output:
            return None
        return output.splitlines()[0][:120]
    except (OSError, subprocess.TimeoutExpired):
        return None


def read_bounded_bytes(path: Path, *, max_bytes: int = _DEFAULT_MAX_BYTES) -> bytes:
    """Read an untrusted scanner output file after enforcing a strict byte ceiling."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(
            f"Scanner output '{path.name}' exceeds size limit ({size} > {max_bytes} bytes)."
        )
    return path.read_bytes()


def read_bounded_json(path: Path, *, max_bytes: int = _DEFAULT_MAX_BYTES) -> Any:
    """Parse JSON from a bounded untrusted scanner output file."""
    raw = read_bounded_bytes(path, max_bytes=max_bytes).decode("utf-8", errors="replace")
    if not raw.strip():
        return None
    return json.loads(raw)


def read_bounded_jsonl(
    path: Path,
    *,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    max_records: int = _DEFAULT_MAX_RECORDS,
) -> list[dict[str, Any]]:
    """Parse JSON Lines output safely with size and record-count caps."""
    raw = read_bounded_bytes(path, max_bytes=max_bytes).decode("utf-8", errors="replace")
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        item = json.loads(stripped)
        if isinstance(item, dict):
            records.append(item)
            if len(records) >= max_records:
                break
    return records


def map_severity(raw: str | None, *, default: Severity = Severity.MEDIUM) -> Severity:
    """Normalise heterogeneous scanner severity labels into the canonical 5-level enum."""
    if not raw:
        return default
    norm = raw.strip().lower()
    if norm in {"critical", "crit"}:
        return Severity.CRITICAL
    if norm in {"high", "error"}:
        return Severity.HIGH
    if norm in {"medium", "med", "moderate", "warning", "warn"}:
        return Severity.MEDIUM
    if norm in {"low", "minor"}:
        return Severity.LOW
    if norm in {"info", "informational", "note", "none", "unknown"}:
        return Severity.INFORMATIONAL
    return default


def validate_no_option_injection(target_value: str) -> str:
    """Reject targets starting with '-' to prevent CLI flag injection."""
    stripped = target_value.strip()
    if not stripped or stripped.startswith("-"):
        raise ValueError(f"Unsafe or empty scanner target value: '{target_value}'.")
    return stripped
