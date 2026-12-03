"""Reports, SBOM dependencies, firmware upload, and optional explanation API routes."""

import hashlib
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, cast

from fastapi import APIRouter, Depends, File, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import CurrentUserDep
from app.assets.schemas import AssetCreateRequest, AssetResponse
from app.assets.service import AssetService
from app.core.audit import utcnow_iso
from app.core.config import Settings
from app.core.errors import NotFoundError, ValidationError
from app.findings.service import FindingService
from app.reports.ai_helper import OptionalLocalAiHelper
from app.reports.generator import ReportCreateRequest, ReportGenerator, ReportResponse
from app.workers.db_models import ArtefactRecord, AssetRecord, DependencyRecord, EnvironmentRecord
from app.workers.db_writer import DatabaseWriter
from shared.schemas.enums import AssetType

router = APIRouter(tags=["reports"])

_MAX_FIRMWARE_BYTES = 256 * 1024 * 1024
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def get_report_generator(request: Request) -> ReportGenerator:
    return cast(ReportGenerator, request.app.state.report_generator)


def get_ai_helper(request: Request) -> OptionalLocalAiHelper:
    return cast(OptionalLocalAiHelper, request.app.state.ai_helper)


ReportGenDep = Annotated[ReportGenerator, Depends(get_report_generator)]
AiHelperDep = Annotated[OptionalLocalAiHelper, Depends(get_ai_helper)]


class DependencyResponse(BaseModel):
    id: str
    asset_id: str
    purl: str | None
    name: str
    version: str
    ecosystem: str
    is_direct: bool
    license: str | None
    last_scanned_at: str


class FirmwareUploadResponse(BaseModel):
    artefact_id: str
    asset: AssetResponse
    sha256: str
    size_bytes: int
    stored_path: str


@router.post(
    "/environments/{env_id}/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_report(
    env_id: str,
    payload: ReportCreateRequest,
    user: CurrentUserDep,
    generator: ReportGenDep,
) -> ReportResponse:
    """Generate and persist a PDF or JSON assessment report."""
    return await generator.generate_report(env_id, payload, actor=user)


@router.get("/environments/{env_id}/reports", response_model=list[ReportResponse])
async def list_reports(
    env_id: str,
    _user: CurrentUserDep,
    generator: ReportGenDep,
) -> list[ReportResponse]:
    """List generated security assessment reports for an environment."""
    return generator.list_reports(env_id)


@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: str,
    _user: CurrentUserDep,
    generator: ReportGenDep,
) -> FileResponse:
    """Download a previously generated PDF or JSON assessment report."""
    abs_path, filename, media_type = generator.get_report_file(report_id)
    return FileResponse(path=abs_path, filename=filename, media_type=media_type)


@router.get("/environments/{env_id}/dependencies", response_model=list[DependencyResponse])
async def list_environment_dependencies(
    env_id: str,
    request: Request,
    _user: CurrentUserDep,
) -> list[DependencyResponse]:
    """List discovered software components/dependencies across an environment."""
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
            select(DependencyRecord)
            .where(DependencyRecord.asset_id.in_(asset_ids))
            .order_by(desc(DependencyRecord.last_scanned_at))
        ).all()
        return [
            DependencyResponse(
                id=r.id,
                asset_id=r.asset_id,
                purl=r.purl,
                name=r.name,
                version=r.version,
                ecosystem=r.ecosystem,
                is_direct=bool(r.is_direct),
                license=r.license,
                last_scanned_at=r.last_scanned_at,
            )
            for r in rows
        ]


@router.post(
    "/environments/{env_id}/firmware/upload",
    response_model=FirmwareUploadResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_firmware_image(
    env_id: str,
    request: Request,
    _user: CurrentUserDep,
    file: Annotated[UploadFile, File(...)],
) -> FirmwareUploadResponse:
    """Safely store an uploaded firmware binary in artefacts/ and register its asset."""
    settings = cast(Settings, request.app.state.settings)
    asset_service = cast(AssetService, request.app.state.asset_service)
    writer = cast(DatabaseWriter, request.app.state.db_writer)

    with request.app.state.session_factory() as session:
        if session.get(EnvironmentRecord, env_id) is None:
            raise NotFoundError(f"Environment '{env_id}' not found.")

    raw_name = Path(file.filename or "firmware.bin").name
    safe_name = _SAFE_FILENAME_RE.sub("_", raw_name).strip("._") or "firmware.bin"

    content = await file.read(_MAX_FIRMWARE_BYTES + 1)
    if not content:
        raise ValidationError("Uploaded firmware file must not be empty.")
    if len(content) > _MAX_FIRMWARE_BYTES:
        raise ValidationError("Firmware image exceeds maximum allowed upload size (256 MiB).")

    digest = hashlib.sha256(content).hexdigest()
    artefact_id = str(uuid.uuid4())
    rel_dir = Path("firmware") / datetime.now(UTC).strftime("%Y%m%d")
    dest_dir = settings.artefacts_dir / rel_dir
    dest_dir.mkdir(parents=True, exist_ok=True)
    stored_name = f"{digest[:12]}_{safe_name}"
    dest_path = (dest_dir / stored_name).resolve()
    if not dest_path.is_relative_to(settings.artefacts_dir.resolve()):
        raise ValidationError("Invalid firmware destination path.")
    dest_path.write_bytes(content)

    now = utcnow_iso()

    def _artefact_tx(session: Session) -> None:
        session.add(
            ArtefactRecord(
                id=artefact_id,
                environment_id=env_id,
                artefact_type="firmware_bin",
                filename=safe_name,
                relative_path=(rel_dir / stored_name).as_posix(),
                sha256=digest,
                size_bytes=len(content),
                created_at=now,
            )
        )

    await writer.submit(_artefact_tx)
    asset = await asset_service.upsert_discovered_asset(
        env_id,
        AssetCreateRequest(
            asset_type=AssetType.FIRMWARE_IMAGE,
            name=safe_name,
            identifier=str(dest_path),
            metadata={"sha256": digest, "artefact_id": artefact_id, "size_bytes": len(content)},
        ),
    )
    return FirmwareUploadResponse(
        artefact_id=artefact_id,
        asset=asset,
        sha256=digest,
        size_bytes=len(content),
        stored_path=str(dest_path),
    )


@router.get("/findings/{finding_id}/explain")
async def explain_finding_summary(
    finding_id: str,
    request: Request,
    _user: CurrentUserDep,
    ai_helper: AiHelperDep,
    use_ai: bool = False,
) -> dict[str, str]:
    """Return deterministic plain-English finding explanation (or optional local AI if enabled)."""
    finding_service = cast(FindingService, request.app.state.finding_service)
    finding = finding_service.get_finding(finding_id)
    if use_ai:
        return await ai_helper.explain_finding(finding)
    return ai_helper.deterministic_explanation(finding)
