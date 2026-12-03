"""Scan execution, cancellation, SSE progress, and tool-health API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import StreamingResponse

from app.api.deps import CurrentUserDep
from app.scans.orchestrator import ScanOrchestrator
from app.scans.project_audit import (
    ProjectAuditRequest,
    ProjectAuditResponse,
    ProjectAuditService,
)
from app.scans.registry import ToolRegistry
from app.scans.schemas import ScanCreateRequest, ScanResponse
from shared.contracts.scanner import ToolHealthStatus

router = APIRouter(tags=["scans"])


def get_orchestrator(request: Request) -> ScanOrchestrator:
    """Return ScanOrchestrator singleton."""
    return cast(ScanOrchestrator, request.app.state.scan_orchestrator)


def get_tool_registry(request: Request) -> ToolRegistry:
    """Return ToolRegistry singleton."""
    return cast(ToolRegistry, request.app.state.tool_registry)


def get_project_audit_service(request: Request) -> ProjectAuditService:
    """Return ProjectAuditService singleton."""
    return cast(ProjectAuditService, request.app.state.project_audit_service)


OrchestratorDep = Annotated[ScanOrchestrator, Depends(get_orchestrator)]
RegistryDep = Annotated[ToolRegistry, Depends(get_tool_registry)]
ProjectAuditDep = Annotated[ProjectAuditService, Depends(get_project_audit_service)]


@router.get("/tools", response_model=list[ToolHealthStatus])
async def list_tool_health(
    _user: CurrentUserDep,
    registry: RegistryDep,
) -> list[ToolHealthStatus]:
    """Report availability, versions, and execution modes of registered scanners."""
    return registry.check_all()


@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreateRequest,
    user: CurrentUserDep,
    orchestrator: OrchestratorDep,
) -> ScanResponse:
    """Validate scope/RBAC and launch a scoped background scan."""
    return await orchestrator.launch_scan(payload, actor=user)


@router.get("/scans", response_model=list[ScanResponse])
async def list_scans(
    _user: CurrentUserDep,
    orchestrator: OrchestratorDep,
    environment_id: Annotated[str | None, Query()] = None,
) -> list[ScanResponse]:
    """List scan runs and task statuses."""
    return orchestrator.list_scans(environment_id=environment_id)


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: str,
    _user: CurrentUserDep,
    orchestrator: OrchestratorDep,
) -> ScanResponse:
    """Retrieve details and task statuses of a single scan."""
    return orchestrator.get_scan(scan_id)


@router.post("/scans/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(
    scan_id: str,
    user: CurrentUserDep,
    orchestrator: OrchestratorDep,
) -> ScanResponse:
    """Cancel an active or queued scan."""
    return await orchestrator.cancel_scan(scan_id, actor=user)


@router.get("/scans/{scan_id}/events")
async def stream_scan_events(
    scan_id: str,
    _user: CurrentUserDep,
    orchestrator: OrchestratorDep,
) -> StreamingResponse:
    """Stream live SSE progress updates for a scan."""
    return StreamingResponse(
        orchestrator.subscribe_events(scan_id),
        media_type="text/event-stream",
    )


@router.post("/project-audit", response_model=ProjectAuditResponse)
async def run_project_directory_audit(
    payload: ProjectAuditRequest,
    user: CurrentUserDep,
    audit_service: ProjectAuditDep,
) -> ProjectAuditResponse:
    """Understand a local directory, orchestrate applicable scanners, and return alerts."""
    return await audit_service.audit_directory(payload, actor=user)
