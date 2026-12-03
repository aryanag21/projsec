"""Shared pytest fixtures for isolated migrated SQLite databases and test clients."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import create_app

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def migrate_test_database(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apply Alembic migrations against an isolated test data directory."""
    monkeypatch.setenv("SECPLATFORM_DATA_DIR", str(settings.data_dir))
    get_settings.cache_clear()
    alembic_cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    command.upgrade(alembic_cfg, "head")
    get_settings.cache_clear()


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Provide an isolated temporary directory and SQLite DB per test."""
    settings = Settings(
        environment="test",
        data_dir=tmp_path / "data",
        log_level="DEBUG",
    )
    settings.ensure_directories()
    return settings


@pytest.fixture
def migrated_settings(
    test_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> Settings:
    """Provide isolated test settings with all Alembic migrations applied."""
    migrate_test_database(test_settings, monkeypatch)
    return test_settings


@pytest.fixture
def client(migrated_settings: Settings) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient wired to a fresh lifespan and migrated temporary DB."""
    get_settings.cache_clear()
    app = create_app(settings_override=migrated_settings)
    with TestClient(app) as test_client:
        yield test_client
