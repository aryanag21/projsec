"""Immutable audit log recording and query service."""

import json
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.workers.db_models import AuditLogRecord
from app.workers.db_writer import DatabaseWriter

AuditOutcome = Literal["success", "denied", "failure"]


def utcnow_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601."""
    return datetime.now(UTC).isoformat()


def write_audit_entry(
    session: Session,
    *,
    user_id: str | None,
    username: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: AuditOutcome,
    details: dict[str, Any] | None = None,
) -> AuditLogRecord:
    """Append an audit log row within an active SQLAlchemy write transaction."""
    sanitised_details = {
        k: v
        for k, v in (details or {}).items()
        if k.lower() not in {"password", "password_hash", "token", "secret", "api_key"}
    }
    entry = AuditLogRecord(
        user_id=user_id,
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details_json=json.dumps(sanitised_details, ensure_ascii=False),
        created_at=utcnow_iso(),
    )
    session.add(entry)
    return entry


class AuditService:
    """High-level async audit logging and querying facade."""

    def __init__(self, writer: DatabaseWriter) -> None:
        self._writer = writer

    async def log(
        self,
        *,
        user_id: str | None,
        username: str,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        outcome: AuditOutcome,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Persist an audit log record via the single-writer queue."""

        def _tx(session: Session) -> None:
            write_audit_entry(
                session,
                user_id=user_id,
                username=username,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                details=details,
            )

        await self._writer.submit(_tx)

    @staticmethod
    def list_logs(
        session: Session,
        *,
        limit: int = 100,
        offset: int = 0,
        action: str | None = None,
        outcome: str | None = None,
    ) -> list[AuditLogRecord]:
        """Return newest-first audit log entries with optional filters."""
        stmt = select(AuditLogRecord)
        if action:
            stmt = stmt.where(AuditLogRecord.action == action)
        if outcome:
            stmt = stmt.where(AuditLogRecord.outcome == outcome)
        stmt = stmt.order_by(desc(AuditLogRecord.id)).offset(offset).limit(limit)
        return list(session.scalars(stmt).all())
