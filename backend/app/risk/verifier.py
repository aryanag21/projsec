"""Targeted re-scan verification engine (FR-52, UC-08)."""

import json
import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.audit import utcnow_iso, write_audit_entry
from app.core.errors import NotFoundError, ValidationError
from app.findings.normaliser import normalise_raw_finding
from app.scans.orchestrator import ScanOrchestrator
from app.scans.schemas import ScanCreateRequest
from app.workers.db_models import (
    AssetRecord,
    ConfigBaselineRecord,
    FindingRecord,
    RemediationRecord,
    UserRecord,
)
from app.workers.db_writer import DatabaseWriter
from collectors.common.factory import get_platform_collector, snapshot_to_findings
from shared.schemas.enums import (
    AssetType,
    FindingLifecycleState,
    ScanMode,
    ScanStatus,
    ScopeTargetType,
)

_TOOL_TO_CATEGORY: dict[str, str] = {
    "gitleaks": "secrets",
    "nmap": "network_discovery",
    "trivy": "dependencies",
    "semgrep": "sast",
    "nuclei": "network_vuln",
    "zap": "api",
    "checkov": "iac",
    "zeek": "traffic",
    "emba": "firmware",
    "binwalk": "firmware",
    "mock_scanner": "mock",
}


class VerifyFixRequest(BaseModel):
    note: str = Field(default="", max_length=2000)
    options: dict[str, Any] = Field(default_factory=dict)


class VerifyFixResponse(BaseModel):
    finding_id: str
    verification_scan_id: str
    verification_result: str  # verified_fixed | still_present | inconclusive
    updated_status: FindingLifecycleState
    summary: str


def _infer_scope_target_type(asset: AssetRecord) -> ScopeTargetType:
    atype = AssetType(asset.asset_type)
    if atype == AssetType.REPOSITORY:
        return ScopeTargetType.REPO_PATH
    if atype in {AssetType.APPLICATION, AssetType.API_ENDPOINT}:
        return ScopeTargetType.URL
    if atype == AssetType.CONTAINER_IMAGE:
        return ScopeTargetType.CONTAINER_REF
    if atype == AssetType.FIRMWARE_IMAGE:
        return ScopeTargetType.FIRMWARE_HASH
    if atype == AssetType.NETWORK_ZONE:
        return ScopeTargetType.CIDR
    return ScopeTargetType.IP


class RemediationVerifier:
    """Re-runs scoped scanners against a finding's target asset to verify resolution."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
        orchestrator: ScanOrchestrator,
    ) -> None:
        self._session_factory = session_factory
        self._writer = writer
        self._orchestrator = orchestrator

    async def verify_finding(
        self,
        finding_id: str,
        payload: VerifyFixRequest,
        *,
        actor: UserRecord,
    ) -> VerifyFixResponse:
        with self._session_factory() as session:
            finding = session.get(FindingRecord, finding_id)
            if finding is None:
                raise NotFoundError(f"Finding '{finding_id}' not found.")
            asset = session.get(AssetRecord, finding.primary_asset_id)
            if asset is None:
                raise NotFoundError("Primary asset for this finding no longer exists.")

        tool_name = finding.source_scanner
        if tool_name == "host_collector":
            return await self._verify_host_collector(
                finding=finding, asset=asset, payload=payload, actor=actor
            )

        category = _TOOL_TO_CATEGORY.get(tool_name)
        if category is None:
            raise ValidationError(
                f"Automated fix verification is not supported for source '{tool_name}'."
            )

        target_type = _infer_scope_target_type(asset)
        target_value = asset.identifier
        if asset.asset_type == AssetType.FIRMWARE_IMAGE.value:
            meta = json.loads(asset.metadata_json or "{}")
            if isinstance(meta, dict) and meta.get("sha256"):
                target_value = str(meta["sha256"])

        scan_mode = (
            ScanMode.PASSIVE
            if category in {"secrets", "dependencies", "sast", "iac", "traffic", "firmware", "mock"}
            else ScanMode.SAFE_ACTIVE
        )

        scan_req = ScanCreateRequest(
            environment_id=finding.environment_id,
            asset_id=asset.id,
            scan_category=category,
            target_type=target_type,
            target_value=target_value,
            scan_mode=scan_mode,
            tools=[tool_name],
            options=payload.options,
            wait_for_completion=True,
        )
        scan_result = await self._orchestrator.launch_scan(scan_req, actor=actor)
        scan_finished_at = scan_result.completed_at or utcnow_iso()

        if scan_result.status != ScanStatus.COMPLETED:
            def _inconclusive_tx(session: Session) -> FindingLifecycleState:
                f_row = session.get(FindingRecord, finding_id)
                cur = FindingLifecycleState(f_row.status if f_row else finding.status)
                session.add(
                    RemediationRecord(
                        id=str(uuid.uuid4()),
                        finding_id=finding_id,
                        actor_user_id=actor.id,
                        previous_status=cur.value,
                        new_status=cur.value,
                        action_note=payload.note or "Verification scan did not complete cleanly.",
                        verification_scan_id=scan_result.id,
                        verification_result="inconclusive",
                        created_at=utcnow_iso(),
                    )
                )
                return cur

            cur_state = await self._writer.submit(_inconclusive_tx)
            return VerifyFixResponse(
                finding_id=finding_id,
                verification_scan_id=scan_result.id,
                verification_result="inconclusive",
                updated_status=cur_state,
                summary=f"Verification scan finished with status '{scan_result.status.value}'.",
            )

        # Check whether the exact finding was re-observed during this verification scan
        verify_task_ids = {t.id for t in scan_result.tasks}

        def _evaluate_tx(session: Session) -> tuple[str, FindingLifecycleState, str]:
            f_row = session.get(FindingRecord, finding_id)
            if f_row is None:
                return "inconclusive", FindingLifecycleState.OPEN, "Finding disappeared."

            still_present = f_row.scan_task_id in verify_task_ids
            return _persist_verification_outcome(
                session=session,
                finding=f_row,
                actor=actor,
                still_present=still_present,
                note=payload.note,
                verification_scan_id=scan_result.id,
                resolved_at=scan_finished_at,
                still_msg=f"Issue remains present as of verification scan {scan_result.id}.",
                fixed_msg=(
                    f"Issue no longer detected in verification scan {scan_result.id}; "
                    "marked resolved."
                ),
                audit_details={"scan_id": scan_result.id},
            )

        res_code, updated_status, summary = await self._writer.submit(_evaluate_tx)
        return VerifyFixResponse(
            finding_id=finding_id,
            verification_scan_id=scan_result.id,
            verification_result=res_code,
            updated_status=updated_status,
            summary=summary,
        )

    async def _verify_host_collector(
        self,
        *,
        finding: FindingRecord,
        asset: AssetRecord,
        payload: VerifyFixRequest,
        actor: UserRecord,
    ) -> VerifyFixResponse:
        with self._session_factory() as session:
            baseline_row = session.scalar(
                select(ConfigBaselineRecord).where(
                    ConfigBaselineRecord.asset_id == asset.id,
                    ConfigBaselineRecord.config_type == "os_sysctl",
                )
            )
        approved_dict = json.loads(baseline_row.baseline_json) if baseline_row else None
        snapshot = get_platform_collector().collect_snapshot(max_software=50)
        raw_findings = snapshot_to_findings(snapshot, approved_baseline=approved_dict)
        still_present = any(
            normalise_raw_finding(
                rf,
                environment_id=finding.environment_id,
                primary_asset_id=asset.id,
                environment_salt=finding.environment_id,
            ).dedup_fingerprint
            == finding.dedup_fingerprint
            for rf in raw_findings
        )
        now = utcnow_iso()

        def _tx(session: Session) -> tuple[str, FindingLifecycleState, str]:
            f_row = session.get(FindingRecord, finding.id)
            if f_row is None:
                return "inconclusive", FindingLifecycleState.OPEN, "Finding disappeared."
            return _persist_verification_outcome(
                session=session,
                finding=f_row,
                actor=actor,
                still_present=still_present,
                note=payload.note,
                verification_scan_id=None,
                resolved_at=now,
                still_msg="Host audit confirmed the configuration finding remains present.",
                fixed_msg="Host audit confirmed configuration finding is no longer present.",
                audit_details={"source": "host_collector"},
            )

        res_code, updated_status, summary = await self._writer.submit(_tx)
        return VerifyFixResponse(
            finding_id=finding.id,
            verification_scan_id="host-collector-audit",
            verification_result=res_code,
            updated_status=updated_status,
            summary=summary,
        )


def _persist_verification_outcome(
    *,
    session: Session,
    finding: FindingRecord,
    actor: UserRecord,
    still_present: bool,
    note: str,
    verification_scan_id: str | None,
    resolved_at: str,
    still_msg: str,
    fixed_msg: str,
    audit_details: dict[str, Any],
) -> tuple[str, FindingLifecycleState, str]:
    prev_status = FindingLifecycleState(finding.status)
    new_status: FindingLifecycleState
    now = utcnow_iso()
    if still_present:
        new_status = (
            FindingLifecycleState.OPEN
            if prev_status == FindingLifecycleState.RESOLVED
            else prev_status
        )
        finding.status = new_status.value
        finding.resolved_at = None
        res_code = "still_present"
        summary = still_msg
    else:
        new_status = FindingLifecycleState.RESOLVED
        finding.status = new_status.value
        finding.resolved_at = resolved_at
        res_code = "verified_fixed"
        summary = fixed_msg

    session.add(
        RemediationRecord(
            id=str(uuid.uuid4()),
            finding_id=finding.id,
            actor_user_id=actor.id,
            previous_status=prev_status.value,
            new_status=new_status.value,
            action_note=note or summary,
            verification_scan_id=verification_scan_id,
            verification_result=res_code,
            created_at=now,
        )
    )
    write_audit_entry(
        session,
        user_id=actor.id,
        username=actor.username,
        action="remediation.verify",
        resource_type="finding",
        resource_id=finding.id,
        outcome="success",
        details={"result": res_code, **audit_details},
    )
    return res_code, new_status, summary
