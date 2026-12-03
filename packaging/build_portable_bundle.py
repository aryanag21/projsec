"""Build a self-contained, zero-setup portable distribution archive under dist/."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess  # noqa: S404 - invoked only with fixed pip wheel download flags
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT_FILES = (
    "Launch-SecPlatform.cmd",
    "launch-secplatform.sh",
    "Dockerfile",
    "docker-compose.yml",
    ".dockerignore",
    ".env.example",
    "README.md",
    "THIRD_PARTY_NOTICES.md",
)

PACKAGE_DIRS = (
    "shared",
    "scanners",
    "collectors",
    "worker",
)

BACKEND_ENTRIES = (
    "app",
    "migrations",
    "alembic.ini",
    "pyproject.toml",
)

EXCLUDE_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "tests",
    "node_modules",
    ".venv",
    "dist",
    "data",
    "build",
    "*.egg-info",
}

EXCLUDE_FILE_SUFFIXES = {".pyc", ".pyo", ".pyd"}


def _should_skip(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in EXCLUDE_DIR_NAMES or part.endswith(".egg-info"):
            return True
    return rel_path.suffix in EXCLUDE_FILE_SUFFIXES


def _copy_tree_filtered(src_root: Path, dst_root: Path) -> None:
    if src_root.is_file():
        dst_root.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_root, dst_root)
        return
    for item in src_root.rglob("*"):
        rel = item.relative_to(src_root)
        if _should_skip(rel):
            continue
        target = dst_root / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def build_portable_bundle(
    *,
    repo_root: Path,
    output_dir: Path,
    bundle_name: str = "secplatform-local-0.1.0-portable",
    archive_format: str = "zip",
    include_wheels: bool = False,
) -> list[Path]:
    """Assemble an instant-run portable bundle under ``output_dir`` and return written files."""
    frontend_dist = repo_root / "frontend" / "dist"
    if not (frontend_dist / "index.html").is_file():
        raise FileNotFoundError(
            f"Built frontend SPA missing at {frontend_dist / 'index.html'}. "
            "Run npm run build first."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="secplatform-stage-") as tmp:
        stage_dir = Path(tmp) / bundle_name
        stage_dir.mkdir(parents=True, exist_ok=True)

        for filename in ROOT_FILES:
            src = repo_root / filename
            if src.is_file():
                shutil.copy2(src, stage_dir / filename)

        for pkg in PACKAGE_DIRS:
            _copy_tree_filtered(repo_root / pkg, stage_dir / pkg)

        for entry in BACKEND_ENTRIES:
            _copy_tree_filtered(repo_root / "backend" / entry, stage_dir / "backend" / entry)

        _copy_tree_filtered(frontend_dist, stage_dir / "frontend" / "dist")
        _copy_tree_filtered(repo_root / "packaging", stage_dir / "packaging")

        if include_wheels:
            wheels_dir = stage_dir / ".wheels"
            wheels_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(  # noqa: S603 - fixed local pip download invocation
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "download",
                    "--dest",
                    str(wheels_dir),
                    str(repo_root / "shared"),
                    str(repo_root / "scanners"),
                    str(repo_root / "collectors"),
                    str(repo_root / "worker"),
                    str(repo_root / "backend"),
                ],
                check=True,
            )

        formats = ["zip", "tar.gz"] if archive_format == "all" else [archive_format]
        for fmt in formats:
            if fmt == "zip":
                archive_path = output_dir / f"{bundle_name}.zip"
                with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for file_path in sorted(stage_dir.rglob("*")):
                        if file_path.is_file():
                            arcname = file_path.relative_to(stage_dir.parent).as_posix()
                            zinfo = zipfile.ZipInfo(arcname)
                            mode = 0o755 if file_path.suffix in {".sh", ".cmd"} else 0o644
                            zinfo.external_attr = (0o100000 | mode) << 16
                            zinfo.compress_type = zipfile.ZIP_DEFLATED
                            zf.writestr(zinfo, file_path.read_bytes())
            elif fmt == "tar.gz":
                archive_path = output_dir / f"{bundle_name}.tar.gz"

                def _set_perms(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo:
                    if tarinfo.isfile() and Path(tarinfo.name).suffix in {".sh", ".cmd"}:
                        tarinfo.mode = 0o755
                    return tarinfo

                with tarfile.open(archive_path, "w:gz") as tf:
                    tf.add(stage_dir, arcname=bundle_name, filter=_set_perms)
            else:
                raise ValueError(f"Unsupported archive format: {fmt}")

            checksum_path = Path(f"{archive_path}.sha256")
            checksum_path.write_text(
                f"{_sha256_file(archive_path)}  {archive_path.name}\n",
                encoding="utf-8",
            )
            written.extend([archive_path, checksum_path])

    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Build portable SecPlatform deliverable archive")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "dist",
        help="Destination folder for portable archives",
    )
    parser.add_argument(
        "--format",
        choices=("zip", "tar.gz", "all"),
        default="zip",
        help="Archive format to emit (default: zip)",
    )
    parser.add_argument(
        "--include-wheels",
        action="store_true",
        help="Embed offline Python dependency wheels inside .wheels/ for air-gapped installs",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    artifacts = build_portable_bundle(
        repo_root=repo_root,
        output_dir=args.output_dir.resolve(),
        archive_format=args.format,
        include_wheels=bool(args.include_wheels),
    )
    for item in artifacts:
        sys.stdout.write(f"Built {item}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
