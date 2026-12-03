"""SQLite WAL engine setup, pragma enforcement, and online backup support."""

import sqlite3
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker


def create_sqlite_engine(sqlite_url: str, busy_timeout_ms: int = 5000) -> Engine:
    """Create a SQLAlchemy Engine tuned for local SQLite WAL concurrency."""
    connect_args: dict[str, Any] = {
        "check_same_thread": False,
        "timeout": max(1.0, busy_timeout_ms / 1000.0),
    }
    engine = create_engine(sqlite_url, connect_args=connect_args, future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_conn: Any, _connection_record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys = ON;")
        cursor.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        cursor.execute("PRAGMA journal_mode = WAL;")
        cursor.execute("PRAGMA synchronous = NORMAL;")
        cursor.close()

    return engine


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a configured SQLAlchemy session factory."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def check_database_readiness(engine: Engine) -> tuple[bool, str]:
    """Verify database connectivity and active SQLite journal mode."""
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
        mode_row = conn.execute(text("PRAGMA journal_mode")).scalar_one()
        return True, str(mode_row)


def backup_sqlite_database(source_db_path: Path, destination_db_path: Path) -> Path:
    """Create a consistent online snapshot of the SQLite database (NFR-19)."""
    if not source_db_path.exists():
        raise FileNotFoundError(f"Source database does not exist: {source_db_path}")

    destination_db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source_db_path) as src_conn, sqlite3.connect(
        destination_db_path
    ) as dst_conn:
        src_conn.backup(dst_conn)
    return destination_db_path
