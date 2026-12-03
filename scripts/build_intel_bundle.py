"""Build a verifiable offline vulnerability intelligence bundle (.tar.gz + manifest.sha256).

Usage:
    python scripts/build_intel_bundle.py --source ./intel_staging --output ./intel-bundle.tar.gz
"""

from __future__ import annotations

import argparse
import hashlib
import io
import tarfile
from pathlib import Path


def build_bundle(source_dir: Path, output_tar_gz: Path) -> list[str]:
    """Package all files in ``source_dir`` into ``output_tar_gz`` with ``manifest.sha256``."""
    resolved_src = source_dir.resolve()
    if not resolved_src.is_dir():
        raise FileNotFoundError(f"Intel source directory not found: {resolved_src}")

    output_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    manifest_lines: list[str] = []
    rel_files: list[str] = []

    with tarfile.open(output_tar_gz, mode="w:gz") as tf:
        for file_path in sorted(resolved_src.rglob("*")):
            if not file_path.is_file() or file_path.name == "manifest.sha256":
                continue
            rel = file_path.relative_to(resolved_src).as_posix()
            data = file_path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            manifest_lines.append(f"{digest}  {rel}")
            rel_files.append(rel)

            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
        m_info = tarfile.TarInfo(name="manifest.sha256")
        m_info.size = len(manifest_bytes)
        tf.addfile(m_info, io.BytesIO(manifest_bytes))

    return rel_files


def main() -> int:
    parser = argparse.ArgumentParser(description="Build offline security intelligence bundle.")
    parser.add_argument("--source", type=Path, required=True, help="Staging directory of rules/DBs")
    parser.add_argument("--output", type=Path, required=True, help="Destination .tar.gz path")
    args = parser.parse_args()

    packaged = build_bundle(args.source, args.output)
    print(f"Packaged {len(packaged)} files with manifest.sha256 into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
