"""Security assessment report aggregation, artefact storage, and download service."""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.audit import utcnow_iso, write_audit_entry
from app.core.config import Settings
from app.core.errors import NotFoundError
from app.reports.pdf_exporter import render_report_pdf
from app.workers.db_models import (
    ArtefactRecord,
    AssetRecord,
    CorrelationGroupRecord,
    EnvironmentRecord,
    FindingRecord,
    ScanRecord,
    ScanTaskRecord,
    ScopeRuleRecord,
    UserRecord,
)
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import FindingLifecycleState


class ReportCreateRequest(BaseModel):
    report_format: Literal["pdf", "json"] = "pdf"
    include_resolved: bool = True
    title_note: str = Field(default="", max_length=200)


class ReportResponse(BaseModel):
    id: str
    environment_id: str
    filename: str
    report_format: str
    sha256: str
    size_bytes: int
    created_at: str


class ReportGenerator:
    """Compile local environment assessment reports and persist PDF/JSON artefacts."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: sessionmaker[Session],
        writer: DatabaseWriter,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._writer = writer

    def build_report_payload(
        self, env_id: str, *, include_resolved: bool = True, title_note: str = ""
    ) -> dict[str, Any]:
        """Collect scoped environment, assets, scans, findings, and honest limitations."""
        with self._session_factory() as session:
            env = session.get(EnvironmentRecord, env_id)
            if env is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")

            scopes = list(
                session.scalars(
                    select(ScopeRuleRecord).where(ScopeRuleRecord.environment_id == env_id)
                ).all()
            )
            assets = list(
                session.scalars(
                    select(AssetRecord).where(AssetRecord.environment_id == env_id)
                ).all()
            )
            asset_names = {a.id: a.name for a in assets}

            scans = list(
                session.scalars(
                    select(ScanRecord)
                    .where(ScanRecord.environment_id == env_id)
                    .order_by(desc(ScanRecord.created_at))
                ).all()
            )
            scan_ids = [s.id for s in scans]
            tasks = (
                list(
                    session.scalars(
                        select(ScanTaskRecord).where(ScanTaskRecord.scan_id.in_(scan_ids))
                    ).all()
                )
                if scan_ids
                else []
            )

            finding_stmt = select(FindingRecord).where(FindingRecord.environment_id == env_id)
            if not include_resolved:
                finding_stmt = finding_stmt.where(
                    FindingRecord.status.notin_(
                        [
                            FindingLifecycleState.RESOLVED.value,
                            FindingLifecycleState.FALSE_POSITIVE.value,
                        ]
                    )
                )
            findings = list(
                session.scalars(
                    finding_stmt.order_by(desc(FindingRecord.risk_score))
                ).all()
            )
            correlations = list(
                session.scalars(
                    select(CorrelationGroupRecord).where(
                        CorrelationGroupRecord.environment_id == env_id
                    )
                ).all()
            )

        limitations: list[str] = [
            "Deterministic checks only: vulnerability matches do not guarantee exploitability.",
        ]
        tools_used = sorted({t.tool_name for t in tasks})
        for s in scans:
            for note in json.loads(s.coverage_notes or "[]"):
                if note not in limitations:
                    limitations.append(str(note))
        for t in tasks:
            if t.status in {"failed", "timed_out", "skipped_unavailable"}:
                limitations.append(
                    f"Task {t.tool_name} ended with status '{t.status}': "
                    f"{t.error_message or 'no details'}"
                )

        open_states = {
            FindingLifecycleState.OPEN.value,
            FindingLifecycleState.UNDER_REVIEW.value,
            FindingLifecycleState.CONFIRMED.value,
        }
        crit_open = sum(
            1 for f in findings if f.status in open_states and f.severity == "critical"
        )
        high_open = sum(
            1 for f in findings if f.status in open_states and f.severity == "high"
        )

        return {
            "generated_at": utcnow_iso(),
            "title_note": title_note.strip(),
            "environment": {
                "id": env.id,
                "name": env.name,
                "description": env.description,
                "os_platform": env.os_platform,
            },
            "scope_summary": [f"{s.target_type}:{s.target_value}" for s in scopes],
            "tools_used": tools_used,
            "summary": {
                "total_assets": len(assets),
                "total_scans": len(scans),
                "total_findings": len(findings),
                "critical_open": crit_open,
                "high_open": high_open,
                "correlation_groups": len(correlations),
            },
            "assets": [
                {
                    "id": a.id,
                    "name": a.name,
                    "type": a.asset_type,
                    "identifier": a.identifier,
                    "exposure": a.exposure,
                    "criticality": a.criticality,
                }
                for a in assets
            ],
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "confidence_tier": f.confidence_tier,
                    "source_scanner": f.source_scanner,
                    "asset_id": f.primary_asset_id,
                    "asset_name": asset_names.get(f.primary_asset_id, f.primary_asset_id),
                    "status": f.status,
                    "risk_score": f.risk_score,
                    "description": f.description,
                    "remediation": f.remediation,
                    "first_detected_at": f.first_detected_at,
                    "last_detected_at": f.last_detected_at,
                }
                for f in findings
            ],
            "coverage_limitations": limitations,
        }

    async def generate_report(
        self,
        env_id: str,
        payload: ReportCreateRequest,
        *,
        actor: UserRecord,
    ) -> ReportResponse:
        """Render PDF or JSON report to local artefacts storage and record metadata."""
        report_dict = self.build_report_payload(
            env_id,
            include_resolved=payload.include_resolved,
            title_note=payload.title_note,
        )
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        report_id = str(uuid.uuid4())
        ext = "pdf" if payload.report_format == "pdf" else "json"
        artefact_type = "pdf_report" if ext == "pdf" else "json_report"
        filename = f"security_report_{stamp}_{report_id[:8]}.{ext}"
        rel_path = Path("reports") / filename
        abs_path = self._settings.artefacts_dir / rel_path
        abs_path.parent.mkdir(parents=True, exist_ok=True)

        if ext == "pdf":
            render_report_pdf(report_dict, abs_path)
        else:
            abs_path.write_text(
                json.dumps(report_dict, indent=2, ensure_ascii=False), encoding="utf-8"
            )

        data = abs_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        now = utcnow_iso()

        def _tx(session: Session) -> None:
            session.add(
                ArtefactRecord(
                    id=report_id,
                    environment_id=env_id,
                    artefact_type=artefact_type,
                    filename=filename,
                    relative_path=rel_path.as_posix(),
                    sha256=digest,
                    size_bytes=len(data),
                    created_at=now,
                )
            )
            write_audit_entry(
                session,
                user_id=actor.id,
                username=actor.username,
                action="report.generate",
                resource_type="report",
                resource_id=report_id,
                outcome="success",
                details={"environment_id": env_id, "format": ext, "filename": filename},
            )

        await self._writer.submit(_tx)
        return ReportResponse(
            id=report_id,
            environment_id=env_id,
            filename=filename,
            report_format=ext,
            sha256=digest,
            size_bytes=len(data),
            created_at=now,
        )

    def list_reports(self, env_id: str) -> list[ReportResponse]:
        with self._session_factory() as session:
            if session.get(EnvironmentRecord, env_id) is None:
                raise NotFoundError(f"Environment '{env_id}' not found.")
            rows = session.scalars(
                select(ArtefactRecord)
                .where(
                    ArtefactRecord.environment_id == env_id,
                    ArtefactRecord.artefact_type.in_(["pdf_report", "json_report"]),
                )
                .order_by(desc(ArtefactRecord.created_at))
            ).all()
            return [
                ReportResponse(
                    id=r.id,
                    environment_id=r.environment_id,
                    filename=r.filename,
                    report_format="pdf" if r.artefact_type == "pdf_report" else "json",
                    sha256=r.sha256,
                    size_bytes=r.size_bytes,
                    created_at=r.created_at,
                )
                for r in rows
            ]

    def get_report_file(self, report_id: str) -> tuple[Path, str, str]:
        with self._session_factory() as session:
            row = session.get(ArtefactRecord, report_id)
            if row is None or row.artefact_type not in {"pdf_report", "json_report"}:
                raise NotFoundError(f"Report '{report_id}' not found.")
            abs_path = (self._settings.artefacts_dir / row.relative_path).resolve()
            if not abs_path.is_relative_to(self._settings.artefacts_dir.resolve()):
                raise NotFoundError("Report path validation failed.")
            if not abs_path.exists():
                raise NotFoundError("Report file is missing from local storage.")
            media = "application/pdf" if row.artefact_type == "pdf_report" else "application/json"
            return abs_path, row.filename, media
