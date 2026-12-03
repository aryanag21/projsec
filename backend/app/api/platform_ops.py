"""Host config baselines, drift audits, PCAP analysis, prerequisite wizard & offline intel."""

import hashlib
import io
import json
import tarfile
import uuid
from typing import Annotated, Any, cast

from fastapi import APIRouter, File, Form, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import AdminUserDep, CurrentUserDep
from app.core.audit import utcnow_iso, write_audit_entry
from app.core.config import Settings
from app.core.errors import NotFoundError, ValidationError
from app.findings.normaliser import normalise_raw_finding
from app.findings.service import FindingService
from app.scans.registry import ToolRegistry
from app.scopes.gate import ScopeGate
from app.scopes.service import EnvironmentService
from app.workers.db_models import (
    AssetRecord,
    ConfigBaselineRecord,
    DependencyRecord,
    EnvironmentRecord,
)
from app.workers.db_writer import DatabaseWriter
from collectors.common.base import HostAuditSnapshot
from collectors.common.factory import get_platform_collector, snapshot_to_findings
from shared.contracts.scanner import ParsedScannerResult, ScanTaskRequest
from shared.schemas.enums import AssetType, ScanMode, ScopeTargetType, UserRole
from worker.communication.client import LinuxWorkerClient

router = APIRouter(tags=["platform-ops"])

_MAX_INTEL_BUNDLE_BYTES = 200 * 1024 * 1024
_MAX_PCAP_BYTES = 100 * 1024 * 1024


class BaselineResponse(BaseModel):
    id: str
    asset_id: str
    config_type: str
    baseline_hash: str
    baseline: dict[str, Any]
    approved_by: str
    approved_at: str
    last_checked_at: str | None
    drift_detected: bool


class HostAuditResponse(BaseModel):
    asset_id: str
    snapshot: HostAuditSnapshot
    software_recorded: int
    findings_created_or_updated: int
    drift_detected: bool


class PrerequisiteStatusResponse(BaseModel):
    os_family: str
    packaging_profile: str
    sast_profile: str
    capture_prerequisites: dict[str, Any]
    tools: list[dict[str, Any]]
    linux_worker_configured: bool
    linux_worker_url: str | None


class IntelBundleImportResponse(BaseModel):
    files_imported: list[str]
    manifest_verified: bool
    intel_dir: str


@router.get("/environments/{env_id}/configs", response_model=list[BaselineResponse])
async def list_environment_baselines(
    env_id: str,
    request: Request,
    _user: CurrentUserDep,
) -> list[BaselineResponse]:
    """List approved configuration baselines and drift state for an environment."""
    with request.app.state.session_factory() as session:
        if session.get(EnvironmentRecord, env_id) is None:
            raise NotFoundError(f"Environment '{env_id}' not found.")
        asset_ids = list(
            session.scalars(
                select(AssetRecord.id).where(AssetRecord.environment_id == env_id)
            ).all()
        )
        if not asset_ids:
            return []
        rows = session.scalars(
            select(ConfigBaselineRecord)
            .where(ConfigBaselineRecord.asset_id.in_(asset_ids))
            .order_by(desc(ConfigBaselineRecord.approved_at))
        ).all()
        return [
            BaselineResponse(
                id=r.id,
                asset_id=r.asset_id,
                config_type=r.config_type,
                baseline_hash=r.baseline_hash,
                baseline=json.loads(r.baseline_json or "{}"),
                approved_by=r.approved_by,
                approved_at=r.approved_at,
                last_checked_at=r.last_checked_at,
                drift_detected=bool(r.drift_detected),
            )
            for r in rows
        ]


@router.post("/assets/{asset_id}/baselines", response_model=BaselineResponse)
async def approve_host_baseline(
    asset_id: str,
    request: Request,
    admin: AdminUserDep,
) -> BaselineResponse:
    """Capture current read-only OS/firewall state and approve it as the baseline."""
    with request.app.state.session_factory() as session:
        asset = session.get(AssetRecord, asset_id)
        if asset is None:
            raise NotFoundError(f"Asset '{asset_id}' not found.")

    collector = get_platform_collector()
    snapshot = collector.collect_snapshot(max_software=250)
    canonical = snapshot.canonical_config_dict()
    b_hash = snapshot.config_hash()
    now = utcnow_iso()
    baseline_id = str(uuid.uuid4())
    writer = cast(DatabaseWriter, request.app.state.db_writer)

    def _tx(session: Session) -> ConfigBaselineRecord:
        existing = session.scalar(
            select(ConfigBaselineRecord).where(
                ConfigBaselineRecord.asset_id == asset_id,
                ConfigBaselineRecord.config_type == "os_sysctl",
            )
        )
        if existing is not None:
            existing.baseline_hash = b_hash
            existing.baseline_json = json.dumps(canonical, ensure_ascii=False)
            existing.approved_by = admin.id
            existing.approved_at = now
            existing.last_checked_at = now
            existing.drift_detected = 0
            rec = existing
        else:
            rec = ConfigBaselineRecord(
                id=baseline_id,
                asset_id=asset_id,
                config_type="os_sysctl",
                baseline_hash=b_hash,
                baseline_json=json.dumps(canonical, ensure_ascii=False),
                approved_by=admin.id,
                approved_at=now,
                last_checked_at=now,
                drift_detected=0,
            )
            session.add(rec)

        write_audit_entry(
            session,
            user_id=admin.id,
            username=admin.username,
            action="config.baseline_approve",
            resource_type="asset",
            resource_id=asset_id,
            outcome="success",
            details={"baseline_hash": b_hash},
        )
        return rec

    rec = await writer.submit(_tx)
    return BaselineResponse(
        id=rec.id,
        asset_id=rec.asset_id,
        config_type=rec.config_type,
        baseline_hash=rec.baseline_hash,
        baseline=json.loads(rec.baseline_json),
        approved_by=rec.approved_by,
        approved_at=rec.approved_at,
        last_checked_at=rec.last_checked_at,
        drift_detected=bool(rec.drift_detected),
    )


@router.post("/assets/{asset_id}/host-audit", response_model=HostAuditResponse)
async def run_local_host_audit(
    asset_id: str,
    request: Request,
    user: CurrentUserDep,
) -> HostAuditResponse:
    """Collect read-only local host state, update package inventory, and check baseline drift."""
    with request.app.state.session_factory() as session:
        asset = session.get(AssetRecord, asset_id)
        if asset is None:
            raise NotFoundError(f"Asset '{asset_id}' not found.")
        baseline_row = session.scalar(
            select(ConfigBaselineRecord).where(
                ConfigBaselineRecord.asset_id == asset_id,
                ConfigBaselineRecord.config_type == "os_sysctl",
            )
        )

    approved_dict = json.loads(baseline_row.baseline_json) if baseline_row else None
    collector = get_platform_collector()
    snapshot = collector.collect_snapshot(max_software=500)
    raw_findings = snapshot_to_findings(snapshot, approved_baseline=approved_dict)

    drift_detected = any(f.category == "config_drift" for f in raw_findings)
    now = utcnow_iso()
    writer = cast(DatabaseWriter, request.app.state.db_writer)

    def _sync_tx(session: Session) -> None:
        a_row = session.get(AssetRecord, asset_id)
        if a_row is not None:
            a_row.os_name = snapshot.os_name
            a_row.os_version = snapshot.os_version
            a_row.last_seen_at = now
        if baseline_row is not None:
            b_row = session.get(ConfigBaselineRecord, baseline_row.id)
            if b_row is not None:
                b_row.last_checked_at = now
                b_row.drift_detected = 1 if drift_detected else 0

        existing_deps = {
            (d.name, d.version, d.ecosystem)
            for d in session.scalars(
                select(DependencyRecord).where(DependencyRecord.asset_id == asset_id)
            ).all()
        }
        for sw in snapshot.installed_software:
            key = (sw.name, sw.version, sw.ecosystem)
            if key not in existing_deps:
                existing_deps.add(key)
                session.add(
                    DependencyRecord(
                        id=str(uuid.uuid4()),
                        asset_id=asset_id,
                        purl=None,
                        name=sw.name,
                        version=sw.version,
                        ecosystem=sw.ecosystem,
                        is_direct=1,
                        license=None,
                        last_scanned_at=now,
                    )
                )

    await writer.submit(_sync_tx)

    finding_service = cast(FindingService, request.app.state.finding_service)
    normalised = [
        normalise_raw_finding(
            raw,
            environment_id=asset.environment_id,
            primary_asset_id=asset.id,
            environment_salt=asset.environment_id,
        )
        for raw in raw_findings
    ]
    affected = await finding_service.ingest_findings(
        normalised, scan_task_id=None, actor_user_id=user.id
    )
    return HostAuditResponse(
        asset_id=asset.id,
        snapshot=snapshot,
        software_recorded=len(snapshot.installed_software),
        findings_created_or_updated=len(affected),
        drift_detected=drift_detected,
    )


@router.post("/environments/{env_id}/traffic/analyze-pcap", response_model=ParsedScannerResult)
async def analyze_pcap_traffic(
    env_id: str,
    request: Request,
    user: CurrentUserDep,
    file: Annotated[UploadFile, File(...)],
    asset_id: Annotated[str, Form()],
    nic_interface: Annotated[str, Form()] = "offline-pcap",
) -> ParsedScannerResult:
    """Ingest a bounded PCAP within scope and analyse via local Zeek or Linux Worker."""
    settings = cast(Settings, request.app.state.settings)
    env_service = cast(EnvironmentService, request.app.state.environment_service)
    scope_gate = cast(ScopeGate, request.app.state.scope_gate)
    finding_service = cast(FindingService, request.app.state.finding_service)

    rules = env_service.get_scope_rule_records(env_id)
    scope_gate.assert_authorised(
        rules,
        target_type=ScopeTargetType.NIC_INTERFACE,
        target_value=nic_interface,
        scan_mode=ScanMode.PASSIVE,
        user_role=UserRole(user.role),
    )

    with request.app.state.session_factory() as session:
        asset = session.get(AssetRecord, asset_id)
        if asset is None or asset.environment_id != env_id:
            raise NotFoundError(f"Asset '{asset_id}' not found in environment '{env_id}'.")

    data = await file.read(_MAX_PCAP_BYTES + 1)
    if not data or len(data) > _MAX_PCAP_BYTES:
        raise ValidationError("PCAP file empty or exceeds 100 MiB upload ceiling.")

    pcap_dir = settings.artefacts_dir / "pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = pcap_dir / f"{uuid.uuid4()}.pcap"
    pcap_path.write_bytes(data)

    registry = cast(ToolRegistry, request.app.state.tool_registry)
    zeek = registry.get("zeek")
    worker_client = cast(
        LinuxWorkerClient | None, getattr(request.app.state, "worker_client", None)
    )

    if worker_client is not None:
        parsed = await worker_client.submit_zeek_pcap(pcap_path, environment_id=env_id)
    elif zeek is not None and zeek.check_availability().execution_mode == "local":
        task_req = ScanTaskRequest(
            task_id=str(uuid.uuid4()),
            scan_id="pcap-direct",
            environment_id=env_id,
            asset_id=asset.id,
            asset_type=AssetType(asset.asset_type),
            target_type=ScopeTargetType.NIC_INTERFACE,
            target_value=nic_interface,
            scan_mode=ScanMode.PASSIVE,
            options={"pcap_path": str(pcap_path)},
        )
        _proc, parsed = await zeek.execute(task_req, base_temp_dir=settings.artefacts_dir)
    else:
        return ParsedScannerResult(
            coverage_notes=[
                "PCAP archived locally, but Zeek protocol analysis requires Linux Zeek or a "
                "configured Controlled Linux Analysis Worker."
            ],
            raw_output_path=str(pcap_path),
        )

    normalised = [
        normalise_raw_finding(
            f,
            environment_id=env_id,
            primary_asset_id=asset.id,
            environment_salt=env_id,
        )
        for f in parsed.findings
    ]
    await finding_service.ingest_findings(
        normalised, scan_task_id=None, actor_user_id=user.id
    )
    return parsed


@router.get("/settings/prerequisites", response_model=PrerequisiteStatusResponse)
async def get_prerequisite_wizard_status(
    request: Request,
    _user: CurrentUserDep,
) -> PrerequisiteStatusResponse:
    """Inspect OS capture prerequisites (Npcap/Nmap/libpcap), tools, and packaging posture."""
    settings = cast(Settings, request.app.state.settings)
    registry = cast(ToolRegistry, request.app.state.tool_registry)
    collector = get_platform_collector()
    return PrerequisiteStatusResponse(
        os_family=settings.os_family,
        packaging_profile=settings.packaging_profile.value,
        sast_profile=settings.sast_profile.value,
        capture_prerequisites=collector.check_capture_prerequisites(),
        tools=[t.model_dump() for t in registry.check_all()],
        linux_worker_configured=bool(settings.linux_worker_url),
        linux_worker_url=settings.linux_worker_url,
    )


@router.post("/settings/intel-bundle", response_model=IntelBundleImportResponse)
async def import_offline_intel_bundle(
    request: Request,
    admin: AdminUserDep,
    file: Annotated[UploadFile, File(...)],
) -> IntelBundleImportResponse:
    """Safely extract an offline vulnerability DB / template .tar.gz bundle with manifest check."""
    settings = cast(Settings, request.app.state.settings)
    writer = cast(DatabaseWriter, request.app.state.db_writer)
    raw = await file.read(_MAX_INTEL_BUNDLE_BYTES + 1)
    if not raw or len(raw) > _MAX_INTEL_BUNDLE_BYTES:
        raise ValidationError("Offline intelligence bundle empty or exceeds 200 MiB.")

    intel_root = settings.intel_dir.resolve()
    intel_root.mkdir(parents=True, exist_ok=True)
    imported: list[str] = []

    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            if m.issym() or m.islnk():
                raise ValidationError(f"Symlink/hardlink rejected in intel bundle: {m.name}")
            target = (intel_root / m.name).resolve()
            if not target.is_relative_to(intel_root):
                raise ValidationError(f"Path traversal rejected in intel bundle: {m.name}")

        manifest_member = next((m for m in members if m.name == "manifest.sha256"), None)
        expected_hashes: dict[str, str] = {}
        if manifest_member is not None and manifest_member.isfile():
            mf = tf.extractfile(manifest_member)
            if mf is not None:
                for line in mf.read().decode("utf-8", errors="replace").splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2:
                        expected_hashes[parts[1].lstrip("./")] = parts[0].lower()

        for m in members:
            if not m.isfile():
                continue
            extracted = tf.extractfile(m)
            if extracted is None:
                continue
            data = extracted.read()
            norm_name = m.name.lstrip("./")
            if expected_hashes and norm_name != "manifest.sha256":
                expected = expected_hashes.get(norm_name)
                if expected is None or hashlib.sha256(data).hexdigest() != expected:
                    raise ValidationError(f"SHA-256 checksum mismatch for '{norm_name}'.")
            dest = (intel_root / norm_name).resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            imported.append(norm_name)

    def _audit_tx(session: Session) -> None:
        write_audit_entry(
            session,
            user_id=admin.id,
            username=admin.username,
            action="intel.bundle_import",
            resource_type="intel",
            outcome="success",
            details={"files_count": len(imported), "manifest_verified": bool(expected_hashes)},
        )

    await writer.submit(_audit_tx)
    return IntelBundleImportResponse(
        files_imported=imported,
        manifest_verified=bool(expected_hashes),
        intel_dir=str(intel_root),
    )
