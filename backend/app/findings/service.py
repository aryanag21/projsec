"""Unified findings persistence, deduplication merge, querying, and lifecycle transitions."""

import json
import uuid

from pydantic import BaseModel, Field
from sqlalchemy import asc, desc, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.audit import utcnow_iso, write_audit_entry
from app.core.errors import NotFoundError
from app.findings.lifecycle import resolve_redetection_status, validate_lifecycle_transition
from app.findings.normaliser import NormalisedFinding
from app.risk.scorer import calculate_explainable_risk
from app.workers.db_models import (
    AssetRecord,
    FindingAssetLinkRecord,
    FindingEvidenceRecord,
    FindingRecord,
    RemediationRecord,
    UserRecord,
)
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import (
    AssetCriticality,
    AssetExposure,
    ConfidenceTier,
    FindingLifecycleState,
    Severity,
)
from shared.schemas.finding import (
    FindingEvidenceItem,
    FindingLocation,
    RiskExplanation,
    UnifiedFindingResponse,
)

_CONFIDENCE_RANK = {
    ConfidenceTier.REQUIRES_VALIDATION.value: 1,
    ConfidenceTier.INFERRED.value: 2,
    ConfidenceTier.SCANNER_REPORTED.value: 3,
    ConfidenceTier.CONFIRMED.value: 4,
}


class FindingStatusUpdateRequest(BaseModel):
    status: FindingLifecycleState
    note: str = Field(default="", max_length=2000)


class RemediationRecordResponse(BaseModel):
    id: str
    finding_id: str
    actor_user_id: str
    previous_status: FindingLifecycleState
    new_status: FindingLifecycleState
    action_note: str
    verification_scan_id: str | None
    verification_result: str | None
    created_at: str


def _record_to_response(
    row: FindingRecord, evidence_rows: list[FindingEvidenceRecord]
) -> UnifiedFindingResponse:
    return UnifiedFindingResponse(
        id=row.id,
        environment_id=row.environment_id,
        primary_asset_id=row.primary_asset_id,
        scan_task_id=row.scan_task_id,
        dedup_fingerprint=row.dedup_fingerprint,
        title=row.title,
        category=row.category,
        severity=Severity(row.severity),
        confidence_tier=ConfidenceTier(row.confidence_tier),
        confidence_score=row.confidence_score,
        source_scanner=row.source_scanner,
        vuln_identifiers=json.loads(row.vuln_identifiers or "[]"),
        location=FindingLocation.model_validate_json(row.location_json),
        evidence=[
            FindingEvidenceItem(
                id=ev.id,
                source_scanner=ev.source_scanner,
                evidence_type=ev.evidence_type,
                summary=ev.summary,
                payload=json.loads(ev.payload_json or "{}"),
                observed_at=ev.observed_at,
            )
            for ev in evidence_rows
        ],
        description=row.description,
        remediation=row.remediation,
        status=FindingLifecycleState(row.status),
        risk_score=row.risk_score,
        risk_explanation=RiskExplanation.model_validate_json(row.risk_explanation or "{}"),
        first_detected_at=row.first_detected_at,
        last_detected_at=row.last_detected_at,
        resolved_at=row.resolved_at,
    )


class FindingService:
    """Manage unified findings, deduplication upserts, risk scoring, and lifecycle history."""

    def __init__(self, session_factory: sessionmaker[Session], writer: DatabaseWriter) -> None:
        self._session_factory = session_factory
        self._writer = writer

    async def ingest_findings(
        self,
        items: list[NormalisedFinding],
        *,
        scan_task_id: str | None,
        actor_user_id: str,
        active_exposed_service: bool = False,
        known_exploited_ids: set[str] | None = None,
    ) -> list[str]:
        """Persist normalised findings through single-writer dedup upsert + risk scoring."""
        if not items:
            return []

        kev_ids = known_exploited_ids or set()
        now = utcnow_iso()

        def _tx(session: Session) -> list[str]:
            affected_ids: list[str] = []
            for item in items:
                asset = session.get(AssetRecord, item.primary_asset_id)
                exposure = (
                    AssetExposure(asset.exposure) if asset is not None else AssetExposure.INTERNAL
                )
                criticality = (
                    AssetCriticality(asset.criticality)
                    if asset is not None
                    else AssetCriticality.MEDIUM
                )
                is_kev = any(vid.upper() in kev_ids for vid in item.vuln_identifiers)

                existing = session.scalar(
                    select(FindingRecord).where(
                        FindingRecord.environment_id == item.environment_id,
                        FindingRecord.dedup_fingerprint == item.dedup_fingerprint,
                    )
                )

                if existing is not None:
                    existing.last_detected_at = now
                    if scan_task_id is not None:
                        existing.scan_task_id = scan_task_id

                    # Upgrade confidence if corroborated by a different/stronger tool
                    if item.source_scanner != existing.source_scanner:
                        existing.confidence_score = min(
                            0.95, max(existing.confidence_score, item.confidence_score) + 0.05
                        )
                    if _CONFIDENCE_RANK.get(item.confidence_tier.value, 0) > _CONFIDENCE_RANK.get(
                        existing.confidence_tier, 0
                    ):
                        existing.confidence_tier = item.confidence_tier.value

                    current_state = FindingLifecycleState(existing.status)
                    new_state, is_regression = resolve_redetection_status(current_state)
                    if is_regression:
                        existing.status = new_state.value
                        existing.resolved_at = None
                        session.add(
                            RemediationRecord(
                                id=str(uuid.uuid4()),
                                finding_id=existing.id,
                                actor_user_id=actor_user_id,
                                previous_status=current_state.value,
                                new_status=new_state.value,
                                action_note="Automatically reopened: issue re-detected in scan.",
                                verification_scan_id=None,
                                verification_result="still_present",
                                created_at=now,
                            )
                        )

                    risk_exp = calculate_explainable_risk(
                        severity=Severity(existing.severity),
                        confidence_tier=ConfidenceTier(existing.confidence_tier),
                        exposure=exposure,
                        criticality=criticality,
                        known_exploited=is_kev,
                        active_exposed_service=active_exposed_service,
                    )
                    existing.risk_score = risk_exp.final_score
                    existing.risk_explanation = risk_exp.model_dump_json()

                    session.add(
                        FindingEvidenceRecord(
                            id=str(uuid.uuid4()),
                            finding_id=existing.id,
                            source_scanner=item.source_scanner,
                            scan_task_id=scan_task_id,
                            evidence_type=item.evidence_type,
                            summary=item.evidence_summary,
                            payload_json=json.dumps(item.evidence_payload, ensure_ascii=False),
                            observed_at=now,
                        )
                    )
                    affected_ids.append(existing.id)
                    continue

                risk_exp = calculate_explainable_risk(
                    severity=item.severity,
                    confidence_tier=item.confidence_tier,
                    exposure=exposure,
                    criticality=criticality,
                    known_exploited=is_kev,
                    active_exposed_service=active_exposed_service,
                )

                finding_id = str(uuid.uuid4())
                record = FindingRecord(
                    id=finding_id,
                    environment_id=item.environment_id,
                    primary_asset_id=item.primary_asset_id,
                    scan_task_id=scan_task_id,
                    dedup_fingerprint=item.dedup_fingerprint,
                    title=item.title,
                    category=item.category,
                    severity=item.severity.value,
                    confidence_tier=item.confidence_tier.value,
                    confidence_score=item.confidence_score,
                    source_scanner=item.source_scanner,
                    vuln_identifiers=json.dumps(item.vuln_identifiers),
                    location_type=item.location.type,
                    location_json=item.location.model_dump_json(),
                    description=item.description,
                    remediation=item.remediation,
                    status=FindingLifecycleState.OPEN.value,
                    risk_score=risk_exp.final_score,
                    risk_explanation=risk_exp.model_dump_json(),
                    first_detected_at=now,
                    last_detected_at=now,
                )
                session.add(record)
                session.flush()

                session.add(
                    FindingEvidenceRecord(
                        id=str(uuid.uuid4()),
                        finding_id=finding_id,
                        source_scanner=item.source_scanner,
                        scan_task_id=scan_task_id,
                        evidence_type=item.evidence_type,
                        summary=item.evidence_summary,
                        payload_json=json.dumps(item.evidence_payload, ensure_ascii=False),
                        observed_at=now,
                    )
                )
                session.add(
                    FindingAssetLinkRecord(
                        finding_id=finding_id,
                        asset_id=item.primary_asset_id,
                        link_role="primary",
                    )
                )
                affected_ids.append(finding_id)
            return affected_ids

        return await self._writer.submit(_tx)

    def list_findings(
        self,
        *,
        environment_id: str | None = None,
        asset_id: str | None = None,
        severity: Severity | None = None,
        status: FindingLifecycleState | None = None,
        category: str | None = None,
        source_scanner: str | None = None,
        search: str | None = None,
        sort: str = "risk_score_desc",
        limit: int = 200,
        offset: int = 0,
    ) -> list[UnifiedFindingResponse]:
        with self._session_factory() as session:
            stmt = select(FindingRecord)
            if environment_id:
                stmt = stmt.where(FindingRecord.environment_id == environment_id)
            if asset_id:
                stmt = stmt.where(FindingRecord.primary_asset_id == asset_id)
            if severity:
                stmt = stmt.where(FindingRecord.severity == severity.value)
            if status:
                stmt = stmt.where(FindingRecord.status == status.value)
            if category:
                stmt = stmt.where(FindingRecord.category == category)
            if source_scanner:
                stmt = stmt.where(FindingRecord.source_scanner == source_scanner)
            if search:
                pattern = f"%{search.strip()}%"
                stmt = stmt.where(
                    FindingRecord.title.ilike(pattern) | FindingRecord.description.ilike(pattern)
                )

            if sort == "risk_score_asc":
                stmt = stmt.order_by(asc(FindingRecord.risk_score))
            elif sort == "last_detected_desc":
                stmt = stmt.order_by(desc(FindingRecord.last_detected_at))
            else:
                stmt = stmt.order_by(
                    desc(FindingRecord.risk_score), desc(FindingRecord.last_detected_at)
                )

            rows = list(session.scalars(stmt.offset(offset).limit(limit)).all())
            return self._hydrate_evidence(session, rows)

    def get_finding(self, finding_id: str) -> UnifiedFindingResponse:
        with self._session_factory() as session:
            row = session.get(FindingRecord, finding_id)
            if row is None:
                raise NotFoundError(f"Finding '{finding_id}' not found.")
            return self._hydrate_evidence(session, [row])[0]

    def list_remediation_history(self, finding_id: str) -> list[RemediationRecordResponse]:
        with self._session_factory() as session:
            if session.get(FindingRecord, finding_id) is None:
                raise NotFoundError(f"Finding '{finding_id}' not found.")
            rows = session.scalars(
                select(RemediationRecord)
                .where(RemediationRecord.finding_id == finding_id)
                .order_by(desc(RemediationRecord.created_at))
            ).all()
            return [
                RemediationRecordResponse(
                    id=r.id,
                    finding_id=r.finding_id,
                    actor_user_id=r.actor_user_id,
                    previous_status=FindingLifecycleState(r.previous_status),
                    new_status=FindingLifecycleState(r.new_status),
                    action_note=r.action_note,
                    verification_scan_id=r.verification_scan_id,
                    verification_result=r.verification_result,
                    created_at=r.created_at,
                )
                for r in rows
            ]

    async def transition_status(
        self,
        finding_id: str,
        payload: FindingStatusUpdateRequest,
        *,
        actor: UserRecord,
    ) -> UnifiedFindingResponse:
        now = utcnow_iso()

        def _tx(session: Session) -> tuple[FindingRecord | None, str | None]:
            row = session.get(FindingRecord, finding_id)
            if row is None:
                return None, "not_found"
            current = FindingLifecycleState(row.status)
            validate_lifecycle_transition(current, payload.status)

            row.status = payload.status.value
            row.resolved_at = now if payload.status == FindingLifecycleState.RESOLVED else None

            session.add(
                RemediationRecord(
                    id=str(uuid.uuid4()),
                    finding_id=row.id,
                    actor_user_id=actor.id,
                    previous_status=current.value,
                    new_status=payload.status.value,
                    action_note=payload.note or f"Status changed to '{payload.status.value}'.",
                    verification_scan_id=None,
                    verification_result=None,
                    created_at=now,
                )
            )
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="finding.status_change",
                resource_type="finding",
                resource_id=row.id,
                outcome="success",
                details={
                    "previous_status": current.value,
                    "new_status": payload.status.value,
                },
            )
            return row, None

        row, err = await self._writer.submit(_tx)
        if err == "not_found" or row is None:
            raise NotFoundError(f"Finding '{finding_id}' not found.")
        return self.get_finding(row.id)

    @staticmethod
    def _hydrate_evidence(
        session: Session, rows: list[FindingRecord]
    ) -> list[UnifiedFindingResponse]:
        if not rows:
            return []
        finding_ids = [r.id for r in rows]
        evidence_rows = session.scalars(
            select(FindingEvidenceRecord)
            .where(FindingEvidenceRecord.finding_id.in_(finding_ids))
            .order_by(asc(FindingEvidenceRecord.observed_at))
        ).all()
        by_finding: dict[str, list[FindingEvidenceRecord]] = {}
        for ev in evidence_rows:
            by_finding.setdefault(ev.finding_id, []).append(ev)
        return [_record_to_response(r, by_finding.get(r.id, [])) for r in rows]
