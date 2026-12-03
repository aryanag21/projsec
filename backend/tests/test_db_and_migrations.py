"""Phase 2 tests for Alembic migrations, SQLite WAL pragmas, single-writer, and backup."""

import asyncio
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.workers.db_engine import (
    backup_sqlite_database,
    build_session_factory,
    check_database_readiness,
    create_sqlite_engine,
)
from app.workers.db_models import EnvironmentRecord
from app.workers.db_writer import DatabaseWriter

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _run_alembic_upgrade(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECPLATFORM_DATA_DIR", str(settings.data_dir))
    get_settings.cache_clear()
    alembic_cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    command.upgrade(alembic_cfg, "head")
    get_settings.cache_clear()


def test_alembic_migration_creates_all_tables_and_constraints(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    _run_alembic_upgrade(test_settings, monkeypatch)

    engine = create_sqlite_engine(test_settings.sqlite_url)
    try:
        ready, journal_mode = check_database_readiness(engine)
        assert ready is True
        assert journal_mode.lower() == "wal"

        with engine.connect() as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table'")
                ).fetchall()
            }
        expected_tables = {
            "users",
            "environments",
            "scope_rules",
            "audit_logs",
            "assets",
            "asset_relationships",
            "dependencies",
            "config_baselines",
            "artefacts",
            "scans",
            "scan_tasks",
            "findings",
            "finding_evidence",
            "finding_asset_links",
            "correlation_groups",
            "correlation_members",
            "remediation_records",
        }
        assert expected_tables.issubset(tables)

        # Verify CHECK constraint rejects invalid finding status
        with sqlite3.connect(test_settings.db_path) as raw_conn:
            raw_conn.execute("PRAGMA foreign_keys = ON;")
            with pytest.raises(sqlite3.IntegrityError):
                raw_conn.execute(
                    "INSERT INTO users (id, username, password_hash, role, created_at) "
                    "VALUES ('u1', 'bad', 'hash', 'superuser', '2026-11-26T00:00:00Z')"
                )
    finally:
        engine.dispose()


async def test_single_writer_queue_handles_concurrent_writes_and_backup(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _run_alembic_upgrade(test_settings, monkeypatch)
    engine = create_sqlite_engine(test_settings.sqlite_url)
    session_factory = build_session_factory(engine)
    writer = DatabaseWriter(session_factory)
    writer.start()

    try:
        async def insert_env(idx: int) -> None:
            def _write(session) -> None:  # type: ignore[no-untyped-def]
                session.add(
                    EnvironmentRecord(
                        id=f"env-{idx}",
                        name=f"Env {idx}",
                        description="Concurrency check",
                        os_platform="windows",
                        created_at="2026-11-26T00:00:00Z",
                        updated_at="2026-11-26T00:00:00Z",
                    )
                )

            await writer.submit(_write)

        await asyncio.gather(*(insert_env(i) for i in range(40)))

        with session_factory() as session:
            count = session.execute(text("SELECT COUNT(*) FROM environments")).scalar_one()
        assert count == 40

        backup_path = tmp_path / "backup" / "secplatform_backup.db"
        backup_sqlite_database(test_settings.db_path, backup_path)
        assert backup_path.exists()
        with sqlite3.connect(backup_path) as bconn:
            backup_count = bconn.execute("SELECT COUNT(*) FROM environments").fetchone()[0]
        assert backup_count == 40
    finally:
        writer.stop()
        engine.dispose()


def test_lifespan_auto_migrates_fresh_empty_data_directory(tmp_path: Path) -> None:
    """Booting the app against a brand-new empty data dir initializes SQLite automatically."""
    from fastapi.testclient import TestClient

    from app.main import create_app

    fresh_dir = tmp_path / "fresh_portable_data"
    assert not fresh_dir.exists()
    fresh_settings = Settings(environment="test", data_dir=fresh_dir, log_level="WARNING")
    app = create_app(settings_override=fresh_settings)
    with TestClient(app) as client:
        ready = client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json()["database_connected"] is True
        status = client.get("/api/v1/auth/bootstrap-status")
        assert status.status_code == 200
        assert status.json()["bootstrap_required"] is True
    assert fresh_settings.db_path.is_file()
