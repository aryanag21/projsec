"""Asset inventory and relationship persistence service synced with NetworkX."""

import json
import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.assets.schemas import (
    AssetCreateRequest,
    AssetGraphResponse,
    AssetResponse,
    AssetUpdateRequest,
    AttackPathResponse,
    RelationshipCreateRequest,
    RelationshipResponse,
)
from app.core.audit import utcnow_iso, write_audit_entry
from app.core.errors import ConflictError, NotFoundError, ValidationError
from app.correlation.graph import AssetGraphService
from app.workers.db_models import (
    AssetRecord,
    AssetRelationshipRecord,
    EnvironmentRecord,
    UserRecord,
)
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import AssetType


class AssetService:
    """Manage registered/discovered assets and keep NetworkX synchronised."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        graph_service: AssetGraphService,
    ) -> None:
        self._session_factory = session_factory
        self._writer = writer
        self._graph = graph_service

    def list_assets(
        self, env_id: str, *, asset_type: AssetType | None = None
    ) -> list[AssetResponse]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            stmt = select(AssetRecord).where(AssetRecord.environment_id == env_id)
            if asset_type is not None:
                stmt = stmt.where(AssetRecord.asset_type == asset_type.value)
            stmt = stmt.order_by(AssetRecord.first_seen_at)
            rows = session.scalars(stmt).all()
            return [AssetResponse.from_record(r) for r in rows]

    def get_asset(self, asset_id: str) -> AssetResponse:
        with self._session_factory() as session:
            row = session.get(AssetRecord, asset_id)
            if row is None:
                raise NotFoundError(f"Asset '{asset_id}' not found.")
            return AssetResponse.from_record(row)

    async def create_asset(
        self, env_id: str, payload: AssetCreateRequest, *, actor: UserRecord
    ) -> AssetResponse:
        now = utcnow_iso()

        def _tx(session: Session) -> tuple[AssetRecord | None, str | None]:
            if session.get(EnvironmentRecord, env_id) is None:
                return None, "env_not_found"
            existing = session.scalar(
                select(AssetRecord).where(
                    AssetRecord.environment_id == env_id,
                    AssetRecord.asset_type == payload.asset_type.value,
                    AssetRecord.identifier == payload.identifier,
                )
            )
            if existing is not None:
                return None, "duplicate"

            record = AssetRecord(
                id=str(uuid.uuid4()),
                environment_id=env_id,
                asset_type=payload.asset_type.value,
                name=payload.name,
                identifier=payload.identifier,
                os_name=payload.os_name,
                os_version=payload.os_version,
                exposure=payload.exposure.value,
                criticality=payload.criticality.value,
                metadata_json=json.dumps(payload.metadata, ensure_ascii=False),
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(record)
            session.flush()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="asset.create",
                resource_type="asset",
                resource_id=record.id,
                outcome="success",
                details={
                    "environment_id": env_id,
                    "asset_type": record.asset_type,
                    "identifier": record.identifier,
                },
            )
            return record, None

        try:
            record, err = await self._writer.submit(_tx)
        except IntegrityError as exc:
            raise ConflictError("An asset with this type and identifier already exists.") from exc
        if err == "env_not_found":
            raise NotFoundError(f"Environment '{env_id}' not found.")
        if err == "duplicate" or record is None:
            raise ConflictError("An asset with this type and identifier already exists.")

        self._graph.upsert_asset(record)
        return AssetResponse.from_record(record)

    async def upsert_discovered_asset(
        self,
        env_id: str,
        payload: AssetCreateRequest,
    ) -> AssetResponse:
        """Idempotently create or refresh an asset discovered during scanning."""
        now = utcnow_iso()

        def _tx(session: Session) -> AssetRecord:
            existing = session.scalar(
                select(AssetRecord).where(
                    AssetRecord.environment_id == env_id,
                    AssetRecord.asset_type == payload.asset_type.value,
                    AssetRecord.identifier == payload.identifier,
                )
            )
            if existing is not None:
                existing.last_seen_at = now
                if payload.os_name:
                    existing.os_name = payload.os_name
                if payload.os_version:
                    existing.os_version = payload.os_version
                if payload.metadata:
                    merged = json.loads(existing.metadata_json or "{}")
                    merged.update(payload.metadata)
                    existing.metadata_json = json.dumps(merged, ensure_ascii=False)
                return existing

            record = AssetRecord(
                id=str(uuid.uuid4()),
                environment_id=env_id,
                asset_type=payload.asset_type.value,
                name=payload.name,
                identifier=payload.identifier,
                os_name=payload.os_name,
                os_version=payload.os_version,
                exposure=payload.exposure.value,
                criticality=payload.criticality.value,
                metadata_json=json.dumps(payload.metadata, ensure_ascii=False),
                first_seen_at=now,
                last_seen_at=now,
            )
            session.add(record)
            return record

        record = await self._writer.submit(_tx)
        self._graph.upsert_asset(record)
        return AssetResponse.from_record(record)

    async def update_asset(
        self, asset_id: str, payload: AssetUpdateRequest, *, actor: UserRecord
    ) -> AssetResponse:
        def _tx(session: Session) -> AssetRecord | None:
            record = session.get(AssetRecord, asset_id)
            if record is None:
                return None
            if payload.name is not None:
                record.name = payload.name
            if payload.os_name is not None:
                record.os_name = payload.os_name
            if payload.os_version is not None:
                record.os_version = payload.os_version
            if payload.exposure is not None:
                record.exposure = payload.exposure.value
            if payload.criticality is not None:
                record.criticality = payload.criticality.value
            if payload.metadata is not None:
                record.metadata_json = json.dumps(payload.metadata, ensure_ascii=False)
            record.last_seen_at = utcnow_iso()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="asset.update",
                resource_type="asset",
                resource_id=record.id,
                outcome="success",
                details={"exposure": record.exposure, "criticality": record.criticality},
            )
            return record

        record = await self._writer.submit(_tx)
        if record is None:
            raise NotFoundError(f"Asset '{asset_id}' not found.")
        self._graph.upsert_asset(record)
        return AssetResponse.from_record(record)

    async def delete_asset(self, asset_id: str, *, actor: UserRecord) -> None:
        def _tx(session: Session) -> str | None:
            record = session.get(AssetRecord, asset_id)
            if record is None:
                return None
            env_id = record.environment_id
            identifier = record.identifier
            session.delete(record)
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="asset.delete",
                resource_type="asset",
                resource_id=asset_id,
                outcome="success",
                details={"identifier": identifier},
            )
            return env_id

        env_id = await self._writer.submit(_tx)
        if env_id is None:
            raise NotFoundError(f"Asset '{asset_id}' not found.")
        self._graph.remove_asset(env_id, asset_id)

    async def create_relationship(
        self, env_id: str, payload: RelationshipCreateRequest, *, actor: UserRecord
    ) -> RelationshipResponse:
        if payload.source_asset_id == payload.target_asset_id:
            raise ValidationError("Self-referential asset relationships are not allowed.")

        def _tx(session: Session) -> tuple[AssetRelationshipRecord | None, str | None]:
            src = session.get(AssetRecord, payload.source_asset_id)
            dst = session.get(AssetRecord, payload.target_asset_id)
            if src is None or dst is None:
                return None, "asset_not_found"
            if src.environment_id != env_id or dst.environment_id != env_id:
                return None, "cross_env_forbidden"

            existing = session.scalar(
                select(AssetRelationshipRecord).where(
                    AssetRelationshipRecord.source_asset_id == payload.source_asset_id,
                    AssetRelationshipRecord.target_asset_id == payload.target_asset_id,
                    AssetRelationshipRecord.relation_type == payload.relation_type.value,
                )
            )
            if existing is not None:
                return existing, None

            rel = AssetRelationshipRecord(
                id=str(uuid.uuid4()),
                environment_id=env_id,
                source_asset_id=payload.source_asset_id,
                target_asset_id=payload.target_asset_id,
                relation_type=payload.relation_type.value,
                confidence=payload.confidence,
                metadata_json=json.dumps(payload.metadata, ensure_ascii=False),
                created_at=utcnow_iso(),
            )
            session.add(rel)
            session.flush()
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="asset.relationship_create",
                resource_type="asset_relationship",
                resource_id=rel.id,
                outcome="success",
                details={
                    "source_asset_id": rel.source_asset_id,
                    "target_asset_id": rel.target_asset_id,
                    "relation_type": rel.relation_type,
                },
            )
            return rel, None

        rel, err = await self._writer.submit(_tx)
        if err == "asset_not_found":
            raise NotFoundError("Source or target asset does not exist.")
        if err == "cross_env_forbidden" or rel is None:
            raise ValidationError("Both assets must belong to the target environment.")

        self._graph.add_relationship(rel)
        return RelationshipResponse.from_record(rel)

    def get_asset_graph(self, asset_id: str, *, depth: int = 2) -> AssetGraphResponse:
        with self._session_factory() as session:
            asset = session.get(AssetRecord, asset_id)
            if asset is None:
                raise NotFoundError(f"Asset '{asset_id}' not found.")
        nodes, edges = self._graph.get_neighbourhood(asset.environment_id, asset_id, depth=depth)
        return AssetGraphResponse(root_asset_id=asset_id, nodes=nodes, edges=edges)

    def list_attack_paths(self, env_id: str) -> list[AttackPathResponse]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
        return self._graph.find_exposed_paths(env_id)
