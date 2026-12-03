"""Environment and authorised ScopeRule persistence service."""

import uuid
from typing import cast

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.audit import utcnow_iso, write_audit_entry
from app.core.errors import ConflictError, NotFoundError
from app.scopes.gate import validate_and_normalise_scope_value
from app.scopes.schemas import (
    EnvironmentCreateRequest,
    EnvironmentResponse,
    EnvironmentUpdateRequest,
    OsPlatform,
    ScopeRuleCreateRequest,
    ScopeRuleResponse,
)
from app.workers.db_models import EnvironmentRecord, ScopeRuleRecord, UserRecord
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import ScopeTargetType


def _to_env_response(row: EnvironmentRecord) -> EnvironmentResponse:
    raw_platform = row.os_platform if row.os_platform in {"linux", "windows", "mixed"} else "mixed"
    platform_val = cast(OsPlatform, raw_platform)
    return EnvironmentResponse(
        id=row.id,
        name=row.name,
        description=row.description,
        os_platform=platform_val,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _to_scope_response(row: ScopeRuleRecord) -> ScopeRuleResponse:
    return ScopeRuleResponse(
        id=row.id,
        environment_id=row.environment_id,
        target_type=ScopeTargetType(row.target_type),
        target_value=row.target_value,
        allow_active=bool(row.allow_active),
        allow_intrusive=bool(row.allow_intrusive),
        notes=row.notes,
        created_by=row.created_by,
        created_at=row.created_at,
    )


class EnvironmentService:
    """Manage assessment environments and their authorised target scope rules."""

    def __init__(self, session_factory: sessionmaker[Session], writer: DatabaseWriter) -> None:
        self._session_factory = session_factory
        self._writer = writer

    def list_environments(self) -> list[EnvironmentResponse]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(EnvironmentRecord).order_by(EnvironmentRecord.created_at)
            ).all()
            return [_to_env_response(r) for r in rows]

    def get_environment(self, env_id: str) -> EnvironmentResponse:
        with self._session_factory() as session:
            row = session.get(EnvironmentRecord, env_id)
            if row is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            return _to_env_response(row)

    async def create_environment(
        self, payload: EnvironmentCreateRequest, *, actor: UserRecord
    ) -> EnvironmentResponse:
        now = utcnow_iso()

        def _tx(session: Session) -> EnvironmentRecord | None:
            existing = session.scalar(
                select(EnvironmentRecord).where(EnvironmentRecord.name == payload.name)
            )
            if existing is not None:
                return None
            record = EnvironmentRecord(
                id=str(uuid.uuid4()),
                name=payload.name,
                description=payload.description,
                os_platform=payload.os_platform,
                created_at=now,
                updated_at=now,
            )
            session.add(record)
            session.flush()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="environment.create",
                resource_type="environment",
                resource_id=record.id,
                outcome="success",
                details={"name": record.name, "os_platform": record.os_platform},
            )
            return record

        try:
            record = await self._writer.submit(_tx)
        except IntegrityError as exc:
            raise ConflictError(f"Environment '{payload.name}' already exists.") from exc
        if record is None:
            raise ConflictError(f"Environment '{payload.name}' already exists.")
        return _to_env_response(record)

    async def update_environment(
        self, env_id: str, payload: EnvironmentUpdateRequest, *, actor: UserRecord
    ) -> EnvironmentResponse:
        def _tx(session: Session) -> EnvironmentRecord | None:
            record = session.get(EnvironmentRecord, env_id)
            if record is None:
                return None
            if payload.name is not None:
                record.name = payload.name
            if payload.description is not None:
                record.description = payload.description
            if payload.os_platform is not None:
                record.os_platform = payload.os_platform
            record.updated_at = utcnow_iso()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="environment.update",
                resource_type="environment",
                resource_id=record.id,
                outcome="success",
                details={"name": record.name, "os_platform": record.os_platform},
            )
            return record

        try:
            record = await self._writer.submit(_tx)
        except IntegrityError as exc:
            raise ConflictError("Environment name conflicts with an existing record.") from exc
        if record is None:
            raise NotFoundError(f"Environment '{env_id}' not found.")
        return _to_env_response(record)

    async def delete_environment(self, env_id: str, *, actor: UserRecord) -> None:
        def _tx(session: Session) -> bool:
            record = session.get(EnvironmentRecord, env_id)
            if record is None:
                return False
            name = record.name
            session.delete(record)
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="environment.delete",
                resource_type="environment",
                resource_id=env_id,
                outcome="success",
                details={"name": name},
            )
            return True

        deleted = await self._writer.submit(_tx)
        if not deleted:
            raise NotFoundError(f"Environment '{env_id}' not found.")

    def list_scope_rules(self, env_id: str) -> list[ScopeRuleResponse]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            rows = session.scalars(
                select(ScopeRuleRecord)
                .where(ScopeRuleRecord.environment_id == env_id)
                .order_by(ScopeRuleRecord.created_at)
            ).all()
            return [_to_scope_response(r) for r in rows]

    def get_scope_rule_records(self, env_id: str) -> list[ScopeRuleRecord]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            return list(
                session.scalars(
                    select(ScopeRuleRecord).where(ScopeRuleRecord.environment_id == env_id)
                ).all()
            )

    async def add_scope_rule(
        self, env_id: str, payload: ScopeRuleCreateRequest, *, actor: UserRecord
    ) -> ScopeRuleResponse:
        normalised_value = validate_and_normalise_scope_value(
            payload.target_type, payload.target_value
        )

        def _tx(session: Session) -> tuple[ScopeRuleRecord | None, str | None]:
            if session.get(EnvironmentRecord, env_id) is None:
                return None, "env_not_found"
            existing = session.scalar(
                select(ScopeRuleRecord).where(
                    ScopeRuleRecord.environment_id == env_id,
                    ScopeRuleRecord.target_type == payload.target_type.value,
                    ScopeRuleRecord.target_value == normalised_value,
                )
            )
            if existing is not None:
                return None, "duplicate"
            rule = ScopeRuleRecord(
                id=str(uuid.uuid4()),
                environment_id=env_id,
                target_type=payload.target_type.value,
                target_value=normalised_value,
                allow_active=1 if payload.allow_active else 0,
                allow_intrusive=1 if payload.allow_intrusive else 0,
                notes=payload.notes,
                created_by=actor.id,
                created_at=utcnow_iso(),
            )
            session.add(rule)
            session.flush()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="scope.create",
                resource_type="scope_rule",
                resource_id=rule.id,
                outcome="success",
                details={
                    "environment_id": env_id,
                    "target_type": rule.target_type,
                    "target_value": rule.target_value,
                    "allow_active": bool(rule.allow_active),
                    "allow_intrusive": bool(rule.allow_intrusive),
                },
            )
            return rule, None

        rule, err = await self._writer.submit(_tx)
        if err == "env_not_found":
            raise NotFoundError(f"Environment '{env_id}' not found.")
        if err == "duplicate" or rule is None:
            raise ConflictError("An identical scope rule already exists in this environment.")
        return _to_scope_response(rule)

    async def delete_scope_rule(self, env_id: str, rule_id: str, *, actor: UserRecord) -> None:
        def _tx(session: Session) -> bool:
            rule = session.get(ScopeRuleRecord, rule_id)
            if rule is None or rule.environment_id != env_id:
                return False
            target_val = rule.target_value
            target_type = rule.target_type
            session.delete(rule)
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="scope.delete",
                resource_type="scope_rule",
                resource_id=rule_id,
                outcome="success",
                details={
                    "environment_id": env_id,
                    "target_type": target_type,
                    "target_value": target_val,
                },
            )
            return True

        deleted = await self._writer.submit(_tx)
        if not deleted:
            raise NotFoundError(f"Scope rule '{rule_id}' not found in environment '{env_id}'.")
