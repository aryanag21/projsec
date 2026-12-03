"""Bounded, scope-enforced scan orchestration engine with fault isolation and SSE events."""

import asyncio
import hashlib
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, sessionmaker

from app.assets.schemas import AssetCreateRequest
from app.assets.service import AssetService
from app.core.audit import utcnow_iso, write_audit_entry
from app.core.config import Settings
from app.core.errors import NotFoundError, ScopeViolationError, ValidationError
from app.findings.normaliser import NormalisedFinding, normalise_raw_finding
from app.findings.service import FindingService
from app.scans.registry import ToolRegistry
from app.scans.schemas import ScanCreateRequest, ScanResponse
from app.scopes.gate import ScopeGate
from app.scopes.service import EnvironmentService
from app.workers.db_models import (
    ArtefactRecord,
    AssetRecord,
    AssetRelationshipRecord,
    DependencyRecord,
    ScanRecord,
    ScanTaskRecord,
    UserRecord,
)
from app.workers.db_writer import DatabaseWriter
from scanners.base.adapter import SubprocessResult
from shared.contracts.scanner import ParsedScannerResult, ScanTaskRequest
from shared.schemas.enums import (
    AssetCriticality,
    AssetExposure,
    AssetType,
    RelationType,
    ScanMode,
    ScanStatus,
    ScopeTargetType,
    UserRole,
)
from worker.communication.client import LinuxWorkerClient

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """Schedules, isolates, executes, cancels, and ingests scoped scan jobs."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        environment_service: EnvironmentService,
        asset_service: AssetService,
        finding_service: FindingService,
        scope_gate: ScopeGate,
        tool_registry: ToolRegistry,
        worker_client: LinuxWorkerClient | None = None,
        max_concurrent_tasks: int = 3,
        on_scan_completed: Callable[[str], Awaitable[Any]] | None = None,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._writer = writer
        self._env_service = environment_service
        self._asset_service = asset_service
        self._finding_service = finding_service
        self._scope_gate = scope_gate
        self._registry = tool_registry
        self._worker_client = worker_client
        self._semaphore = asyncio.Semaphore(max_concurrent_tasks)
        self._on_scan_completed = on_scan_completed
        self._active_jobs: dict[str, asyncio.Task[None]] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    async def launch_scan(
        self, payload: ScanCreateRequest, *, actor: UserRecord
    ) -> ScanResponse:
        """Validate scope and RBAC, create Scan + ScanTasks, and dispatch worker execution."""
        rules = self._env_service.get_scope_rule_records(payload.environment_id)
        with self._session_factory() as session:
            asset = session.get(AssetRecord, payload.asset_id)
        if asset is None or asset.environment_id != payload.environment_id:
            raise NotFoundError(
                f"Asset '{payload.asset_id}' not found in environment '{payload.environment_id}'."
            )

        # Mandatory pre-flight ScopeGate enforcement
        try:
            self._scope_gate.assert_authorised(
                rules,
                target_type=payload.target_type,
                target_value=payload.target_value,
                scan_mode=payload.scan_mode,
                user_role=UserRole(actor.role),
                resolve_dns=(payload.scan_mode != ScanMode.PASSIVE),
            )
        except ScopeViolationError as exc:
            await self._record_scope_denial(actor, payload, exc.message)
            raise

        tool_names = self._registry.select_tools_for_request(
            scan_category=payload.scan_category,
            asset_type=AssetType(asset.asset_type),
            scan_mode=payload.scan_mode,
            target_value=payload.target_value,
            requested_tools=payload.tools,
        )
        if not tool_names:
            raise ValidationError(
                f"No compatible tools matched category '{payload.scan_category}' "
                f"for asset type '{asset.asset_type}'."
            )

        effective_target = self._resolve_effective_target(payload, asset)

        scan_id = str(uuid.uuid4())
        now = utcnow_iso()

        def _create_tx(session: Session) -> tuple[ScanRecord, list[ScanTaskRecord]]:
            scan = ScanRecord(
                id=scan_id,
                environment_id=payload.environment_id,
                initiated_by=actor.id,
                scan_mode=payload.scan_mode.value,
                scan_category=payload.scan_category,
                target_summary=f"{payload.target_type.value}:{payload.target_value}",
                status=ScanStatus.QUEUED.value,
                coverage_notes="[]",
                created_at=now,
            )
            session.add(scan)
            session.flush()

            tasks: list[ScanTaskRecord] = []
            for tool_name in tool_names:
                task = ScanTaskRecord(
                    id=str(uuid.uuid4()),
                    scan_id=scan_id,
                    tool_name=tool_name,
                    asset_id=asset.id,
                    execution_host="local",
                    status="queued",
                )
                session.add(task)
                tasks.append(task)

            audit_action = (
                "scan.launch_intrusive"
                if payload.scan_mode == ScanMode.INTRUSIVE_APPROVED
                else "scan.launch"
            )
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action=audit_action,
                resource_type="scan",
                resource_id=scan_id,
                outcome="success",
                details={
                    "environment_id": payload.environment_id,
                    "scan_category": payload.scan_category,
                    "scan_mode": payload.scan_mode.value,
                    "tools": tool_names,
                },
            )
            return scan, tasks

        await self._writer.submit(_create_tx)
        job = asyncio.create_task(
            self._execute_scan(
                scan_id,
                payload,
                asset,
                actor,
                effective_target=effective_target,
            )
        )
        self._active_jobs[scan_id] = job

        if payload.wait_for_completion:
            await job

        return self.get_scan(scan_id)

    async def cancel_scan(self, scan_id: str, *, actor: UserRecord) -> ScanResponse:
        """Request cancellation of a running or queued scan."""
        scan = self.get_scan(scan_id)
        job = self._active_jobs.get(scan_id)
        if job is not None and not job.done():
            job.cancel()
            try:
                await job
            except asyncio.CancelledError:
                pass
        else:
            now = utcnow_iso()

            def _cancel_tx(session: Session) -> None:
                row = session.get(ScanRecord, scan_id)
                if row is not None and row.status in {"queued", "running"}:
                    row.status = ScanStatus.CANCELLED.value
                    row.completed_at = now
                write_audit_entry(
                    session,
                    user_id=actor.id,
                    username=actor.username,
                    action="scan.cancel",
                    resource_type="scan",
                    resource_id=scan_id,
                    outcome="success",
                    details={"previous_status": scan.status.value},
                )

            await self._writer.submit(_cancel_tx)
        return self.get_scan(scan_id)

    def get_scan(self, scan_id: str) -> ScanResponse:
        with self._session_factory() as session:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise NotFoundError(f"Scan '{scan_id}' not found.")
            tasks = list(
                session.scalars(
                    select(ScanTaskRecord).where(ScanTaskRecord.scan_id == scan_id)
                ).all()
            )
            return ScanResponse.from_record(scan, tasks)

    def list_scans(self, environment_id: str | None = None) -> list[ScanResponse]:
        with self._session_factory() as session:
            stmt = select(ScanRecord).order_by(desc(ScanRecord.created_at))
            if environment_id:
                stmt = stmt.where(ScanRecord.environment_id == environment_id)
            scans = list(session.scalars(stmt).all())
            scan_ids = [s.id for s in scans]
            tasks_by_scan: dict[str, list[ScanTaskRecord]] = {}
            if scan_ids:
                all_tasks = session.scalars(
                    select(ScanTaskRecord).where(ScanTaskRecord.scan_id.in_(scan_ids))
                ).all()
                for t in all_tasks:
                    tasks_by_scan.setdefault(t.scan_id, []).append(t)
            return [ScanResponse.from_record(s, tasks_by_scan.get(s.id, [])) for s in scans]

    async def subscribe_events(self, scan_id: str) -> AsyncIterator[str]:
        """Yield SSE-formatted JSON events for live scan progress."""
        _ = self.get_scan(scan_id)
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._subscribers.setdefault(scan_id, []).append(queue)
        try:
            current = self.get_scan(scan_id)
            yield f"data: {current.model_dump_json()}\n\n"
            if current.status not in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
                return
            while True:
                event_payload = await asyncio.wait_for(queue.get(), timeout=30.0)
                yield f"data: {json.dumps(event_payload)}\n\n"
                if event_payload.get("terminal"):
                    break
        except TimeoutError:
            yield 'data: {"type": "heartbeat"}\n\n'
        finally:
            subs = self._subscribers.get(scan_id, [])
            if queue in subs:
                subs.remove(queue)

    async def shutdown(self) -> None:
        """Cancel any active scan jobs cleanly on backend shutdown."""
        for job in list(self._active_jobs.values()):
            if not job.done():
                job.cancel()
        for job in list(self._active_jobs.values()):
            try:
                await job
            except asyncio.CancelledError:
                logger.debug("Cancelled active scan job during shutdown.")
            except Exception as exc:
                logger.debug("Active scan job raised during shutdown: %s", exc)
        self._active_jobs.clear()

    def _resolve_effective_target(
        self, payload: ScanCreateRequest, asset: AssetRecord
    ) -> str:
        """Resolve local filesystem path for verified FIRMWARE_HASH assets."""
        if payload.target_type != ScopeTargetType.FIRMWARE_HASH:
            return payload.target_value
        if asset.asset_type != AssetType.FIRMWARE_IMAGE.value:
            raise ValidationError(
                "firmware_hash target_type requires a firmware_image asset."
            )
        meta = json.loads(asset.metadata_json or "{}")
        expected_sha = str(meta.get("sha256") or "").strip().lower()
        if expected_sha and expected_sha != payload.target_value.strip().lower():
            raise ValidationError("Firmware SHA-256 does not match registered asset digest.")
        fw_path = Path(asset.identifier).resolve()
        artefacts_root = self._settings.artefacts_dir.resolve()
        if not fw_path.is_file() or not fw_path.is_relative_to(artefacts_root):
            raise ValidationError(
                "Uploaded firmware binary could not be verified in local artefacts storage."
            )
        return str(fw_path)

    async def _execute_scan(
        self,
        scan_id: str,
        payload: ScanCreateRequest,
        asset: AssetRecord,
        actor: UserRecord,
        *,
        effective_target: str | None = None,
    ) -> None:
        started_at = utcnow_iso()
        await self._update_scan_status(scan_id, ScanStatus.RUNNING, started_at=started_at)
        await self._emit_event(scan_id, {"type": "scan_started", "scan_id": scan_id})

        coverage_notes: list[str] = []
        any_failed = False
        any_succeeded = False

        try:
            with self._session_factory() as session:
                tasks = list(
                    session.scalars(
                        select(ScanTaskRecord).where(ScanTaskRecord.scan_id == scan_id)
                    ).all()
                )

            for task in tasks:
                adapter = self._registry.get(task.tool_name)
                if adapter is None:
                    note = f"Tool '{task.tool_name}' is not registered in this runtime."
                    coverage_notes.append(note)
                    any_failed = True
                    await self._update_task_status(
                        task.id, status="skipped_unavailable", error_message=note
                    )
                    continue

                health = adapter.check_availability()
                if not health.available:
                    note = f"Tool '{task.tool_name}' unavailable: {health.details}"
                    coverage_notes.append(note)
                    any_failed = True
                    await self._update_task_status(
                        task.id,
                        status="skipped_unavailable",
                        tool_version=health.version,
                        error_message=note,
                    )
                    continue

                await self._update_task_status(
                    task.id,
                    status="running",
                    tool_version=health.version,
                    execution_host=health.execution_mode,
                    started_at=utcnow_iso(),
                )

                task_req = ScanTaskRequest(
                    task_id=task.id,
                    scan_id=scan_id,
                    environment_id=payload.environment_id,
                    asset_id=asset.id,
                    asset_type=AssetType(asset.asset_type),
                    target_type=payload.target_type,
                    target_value=effective_target or payload.target_value,
                    scan_mode=payload.scan_mode,
                    options=payload.options,
                )

                timeout_override = payload.options.get("timeout_seconds")
                timeout_val = int(timeout_override) if timeout_override is not None else None

                try:
                    async with self._semaphore:
                        if (
                            health.execution_mode == "linux_worker"
                            and self._worker_client is not None
                        ):
                            parsed = await self._dispatch_to_worker(
                                task.tool_name, task_req
                            )
                            proc_res = SubprocessResult(
                                exit_code=0, stdout="", stderr="", timed_out=False
                            )
                        else:
                            proc_res, parsed = await adapter.execute(
                                task_req,
                                base_temp_dir=self._settings.artefacts_dir,
                                timeout_seconds=timeout_val,
                            )
                except TimeoutError as exc:
                    any_failed = True
                    msg = f"Task timed out: {exc}"
                    coverage_notes.append(f"{task.tool_name}: {msg}")
                    await self._update_task_status(
                        task.id,
                        status="timed_out",
                        error_message=msg,
                        completed_at=utcnow_iso(),
                    )
                    continue
                except Exception as exc:
                    any_failed = True
                    msg = f"Scanner error: {exc}"
                    coverage_notes.append(f"{task.tool_name}: {msg}")
                    logger.warning("ScanTask %s (%s) failed: %s", task.id, task.tool_name, exc)
                    await self._update_task_status(
                        task.id,
                        status="failed",
                        error_message=msg,
                        completed_at=utcnow_iso(),
                    )
                    continue

                if proc_res.timed_out:
                    any_failed = True
                    msg = "Subprocess exceeded timeout budget."
                    coverage_notes.append(f"{task.tool_name}: {msg}")
                    await self._update_task_status(
                        task.id,
                        status="timed_out",
                        exit_code=proc_res.exit_code,
                        error_message=msg,
                        completed_at=utcnow_iso(),
                    )
                    continue

                raw_artefact_id = await self._store_raw_output_if_present(
                    payload.environment_id, task.id, task.tool_name, proc_res.stdout
                )
                await self._ingest_parsed_result(
                    environment_id=payload.environment_id,
                    default_asset=asset,
                    scan_task_id=task.id,
                    actor_user_id=actor.id,
                    parsed=parsed,
                    active_exposed=(payload.scan_mode != ScanMode.PASSIVE),
                )
                coverage_notes.extend(parsed.coverage_notes)
                any_succeeded = True
                await self._update_task_status(
                    task.id,
                    status="completed",
                    exit_code=proc_res.exit_code,
                    raw_artefact_id=raw_artefact_id,
                    completed_at=utcnow_iso(),
                )
                await self._emit_event(
                    scan_id,
                    {
                        "type": "task_completed",
                        "task_id": task.id,
                        "tool_name": task.tool_name,
                        "findings_count": len(parsed.findings),
                    },
                )

            final_status = ScanStatus.COMPLETED
            if any_failed and any_succeeded:
                final_status = ScanStatus.COMPLETED_WITH_WARNINGS
            elif any_failed and not any_succeeded:
                final_status = ScanStatus.FAILED

            await self._update_scan_status(
                scan_id,
                final_status,
                completed_at=utcnow_iso(),
                coverage_notes=coverage_notes,
            )
            if any_succeeded and self._on_scan_completed is not None:
                await self._on_scan_completed(payload.environment_id)
            await self._emit_event(
                scan_id,
                {"type": "scan_finished", "status": final_status.value, "terminal": True},
            )
        except asyncio.CancelledError:
            await self._update_scan_status(
                scan_id,
                ScanStatus.CANCELLED,
                completed_at=utcnow_iso(),
                coverage_notes=[*coverage_notes, "Scan cancelled by operator."],
            )
            await self._emit_event(
                scan_id, {"type": "scan_cancelled", "status": "cancelled", "terminal": True}
            )
            raise
        finally:
            self._active_jobs.pop(scan_id, None)

    async def _ingest_parsed_result(
        self,
        *,
        environment_id: str,
        default_asset: AssetRecord,
        scan_task_id: str,
        actor_user_id: str,
        parsed: ParsedScannerResult,
        active_exposed: bool,
    ) -> None:
        # 1. Upsert any discovered assets (e.g., Nmap discovered hosts/services)
        asset_id_by_ident: dict[str, str] = {default_asset.identifier: default_asset.id}
        for disc in parsed.discovered_assets:
            disc_req = AssetCreateRequest(
                asset_type=AssetType(disc["asset_type"]),
                name=str(disc["name"]),
                identifier=str(disc["identifier"]),
                os_name=disc.get("os_name"),
                os_version=disc.get("os_version"),
                exposure=AssetExposure(disc.get("exposure", default_asset.exposure)),
                criticality=AssetCriticality(disc.get("criticality", default_asset.criticality)),
                metadata=dict(disc.get("metadata", {})),
            )
            upserted = await self._asset_service.upsert_discovered_asset(environment_id, disc_req)
            asset_id_by_ident[upserted.identifier] = upserted.id

            parent_ident = disc.get("parent_identifier")
            rel_type = disc.get("relation_type", RelationType.EXPOSES.value)
            if parent_ident and parent_ident in asset_id_by_ident:
                await self._ensure_relationship(
                    environment_id=environment_id,
                    source_asset_id=asset_id_by_ident[parent_ident],
                    target_asset_id=upserted.id,
                    relation_type=str(rel_type),
                )

        # 2. Persist discovered dependencies (e.g., Trivy / Syft)
        if parsed.discovered_dependencies:
            now = utcnow_iso()

            def _dep_tx(session: Session) -> None:
                for dep in parsed.discovered_dependencies:
                    session.add(
                        DependencyRecord(
                            id=str(uuid.uuid4()),
                            asset_id=default_asset.id,
                            purl=dep.purl,
                            name=dep.name,
                            version=dep.version,
                            ecosystem=dep.ecosystem,
                            is_direct=1 if dep.is_direct else 0,
                            license=dep.license,
                            last_scanned_at=now,
                        )
                    )

            await self._writer.submit(_dep_tx)

        # 3. Normalise & ingest findings
        normalised: list[NormalisedFinding] = []
        for raw in parsed.findings:
            target_asset_id = default_asset.id
            if raw.asset_identifier_override:
                if raw.asset_identifier_override in asset_id_by_ident:
                    target_asset_id = asset_id_by_ident[raw.asset_identifier_override]
                elif raw.asset_type_override is not None:
                    upserted = await self._asset_service.upsert_discovered_asset(
                        environment_id,
                        AssetCreateRequest(
                            asset_type=raw.asset_type_override,
                            name=raw.asset_name_override or raw.asset_identifier_override,
                            identifier=raw.asset_identifier_override,
                            exposure=AssetExposure(default_asset.exposure),
                            criticality=AssetCriticality(default_asset.criticality),
                            metadata=raw.discovered_metadata,
                        ),
                    )
                    asset_id_by_ident[upserted.identifier] = upserted.id
                    target_asset_id = upserted.id

            normalised.append(
                normalise_raw_finding(
                    raw,
                    environment_id=environment_id,
                    primary_asset_id=target_asset_id,
                    environment_salt=environment_id,
                )
            )

        await self._finding_service.ingest_findings(
            normalised,
            scan_task_id=scan_task_id,
            actor_user_id=actor_user_id,
            active_exposed_service=active_exposed,
        )

    async def _ensure_relationship(
        self,
        *,
        environment_id: str,
        source_asset_id: str,
        target_asset_id: str,
        relation_type: str,
    ) -> None:
        if source_asset_id == target_asset_id:
            return
        now = utcnow_iso()

        def _tx(session: Session) -> AssetRelationshipRecord | None:
            existing = session.scalar(
                select(AssetRelationshipRecord).where(
                    AssetRelationshipRecord.source_asset_id == source_asset_id,
                    AssetRelationshipRecord.target_asset_id == target_asset_id,
                    AssetRelationshipRecord.relation_type == relation_type,
                )
            )
            if existing is not None:
                return None
            rel = AssetRelationshipRecord(
                id=str(uuid.uuid4()),
                environment_id=environment_id,
                source_asset_id=source_asset_id,
                target_asset_id=target_asset_id,
                relation_type=relation_type,
                confidence=1.0,
                metadata_json="{}",
                created_at=now,
            )
            session.add(rel)
            return rel

        created = await self._writer.submit(_tx)
        if created is not None:
            self._asset_service._graph.add_relationship(created)

    async def _dispatch_to_worker(
        self, tool_name: str, task_req: ScanTaskRequest
    ) -> ParsedScannerResult:
        assert self._worker_client is not None
        if tool_name in {"emba", "binwalk"}:
            return await self._worker_client.submit_firmware(
                Path(task_req.target_value),
                environment_id=task_req.environment_id,
                prefer_emba=(tool_name == "emba"),
            )
        if tool_name == "zeek":
            pcap_val = task_req.options.get("pcap_path")
            if not isinstance(pcap_val, str) or not pcap_val.strip():
                raise ValidationError(
                    "Linux worker Zeek task requires an uploaded/captured 'pcap_path' option."
                )
            return await self._worker_client.submit_zeek_pcap(
                Path(pcap_val),
                environment_id=task_req.environment_id,
            )
        raise ValidationError(f"Tool '{tool_name}' does not support linux_worker dispatch.")

    async def _store_raw_output_if_present(
        self, environment_id: str, task_id: str, tool_name: str, stdout: str
    ) -> str | None:
        if not stdout.strip():
            return None
        rel_dir = Path("raw_outputs") / datetime.now(UTC).strftime("%Y%m%d")
        target_dir = self._settings.artefacts_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{tool_name}_{task_id}.txt"
        out_path = target_dir / filename
        data = stdout.encode("utf-8", errors="replace")
        out_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        artefact_id = str(uuid.uuid4())
        now = utcnow_iso()

        def _tx(session: Session) -> None:
            session.add(
                ArtefactRecord(
                    id=artefact_id,
                    environment_id=environment_id,
                    artefact_type="raw_scan_output",
                    filename=filename,
                    relative_path=(rel_dir / filename).as_posix(),
                    sha256=digest,
                    size_bytes=len(data),
                    created_at=now,
                )
            )

        await self._writer.submit(_tx)
        return artefact_id

    async def _update_scan_status(
        self,
        scan_id: str,
        status: ScanStatus,
        *,
        started_at: str | None = None,
        completed_at: str | None = None,
        coverage_notes: list[str] | None = None,
    ) -> None:
        def _tx(session: Session) -> None:
            row = session.get(ScanRecord, scan_id)
            if row is None:
                return
            row.status = status.value
            if started_at is not None:
                row.started_at = started_at
            if completed_at is not None:
                row.completed_at = completed_at
            if coverage_notes is not None:
                row.coverage_notes = json.dumps(coverage_notes, ensure_ascii=False)

        await self._writer.submit(_tx)

    async def _update_task_status(
        self,
        task_id: str,
        *,
        status: str,
        tool_version: str | None = None,
        execution_host: str | None = None,
        exit_code: int | None = None,
        error_message: str | None = None,
        raw_artefact_id: str | None = None,
        started_at: str | None = None,
        completed_at: str | None = None,
    ) -> None:
        def _tx(session: Session) -> None:
            row = session.get(ScanTaskRecord, task_id)
            if row is None:
                return
            row.status = status
            if tool_version is not None:
                row.tool_version = tool_version
            if execution_host is not None:
                row.execution_host = execution_host
            if exit_code is not None:
                row.exit_code = exit_code
            if error_message is not None:
                row.error_message = error_message
            if raw_artefact_id is not None:
                row.raw_artefact_id = raw_artefact_id
            if started_at is not None:
                row.started_at = started_at
            if completed_at is not None:
                row.completed_at = completed_at

        await self._writer.submit(_tx)

    async def _record_scope_denial(
        self, actor: UserRecord, payload: ScanCreateRequest, reason: str
    ) -> None:
        def _tx(session: Session) -> None:
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="scan.scope_denied",
                resource_type="environment",
                resource_id=payload.environment_id,
                outcome="denied",
                details={
                    "target_type": payload.target_type.value,
                    "target_value": payload.target_value,
                    "scan_mode": payload.scan_mode.value,
                    "reason": reason,
                },
            )

        await self._writer.submit(_tx)

    async def _emit_event(self, scan_id: str, payload: dict[str, Any]) -> None:
        for queue in list(self._subscribers.get(scan_id, [])):
            await queue.put(payload)
