"""Unified findings query, lifecycle triage, and remediation history API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUserDep
from app.findings.service import (
    FindingService,
    FindingStatusUpdateRequest,
    RemediationRecordResponse,
)
from shared.schemas.enums import FindingLifecycleState, Severity
from shared.schemas.finding import UnifiedFindingResponse

router = APIRouter(prefix="/findings", tags=["findings"])


def get_finding_service(request: Request) -> FindingService:
    """Return FindingService singleton."""
    return cast(FindingService, request.app.state.finding_service)


FindingServiceDep = Annotated[FindingService, Depends(get_finding_service)]


@router.get("", response_model=list[UnifiedFindingResponse])
async def list_findings(
    _user: CurrentUserDep,
    finding_service: FindingServiceDep,
    environment_id: Annotated[str | None, Query()] = None,
    asset_id: Annotated[str | None, Query()] = None,
    severity: Annotated[Severity | None, Query()] = None,
    status: Annotated[FindingLifecycleState | None, Query()] = None,
    category: Annotated[str | None, Query()] = None,
    source_scanner: Annotated[str | None, Query()] = None,
    search: Annotated[str | None, Query()] = None,
    sort: Annotated[str, Query()] = "risk_score_desc",
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[UnifiedFindingResponse]:
    """Query unified findings with filters and risk-prioritised sorting."""
    return finding_service.list_findings(
        environment_id=environment_id,
        asset_id=asset_id,
        severity=severity,
        status=status,
        category=category,
        source_scanner=source_scanner,
        search=search,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/{finding_id}", response_model=UnifiedFindingResponse)
async def get_finding(
    finding_id: str,
    _user: CurrentUserDep,
    finding_service: FindingServiceDep,
) -> UnifiedFindingResponse:
    """Retrieve a single unified finding with its supporting evidence."""
    return finding_service.get_finding(finding_id)


@router.patch("/{finding_id}/status", response_model=UnifiedFindingResponse)
async def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdateRequest,
    user: CurrentUserDep,
    finding_service: FindingServiceDep,
) -> UnifiedFindingResponse:
    """Transition finding lifecycle status across the 6 canonical states."""
    return await finding_service.transition_status(finding_id, payload, actor=user)


@router.get("/{finding_id}/remediations", response_model=list[RemediationRecordResponse])
async def get_remediation_history(
    finding_id: str,
    _user: CurrentUserDep,
    finding_service: FindingServiceDep,
) -> list[RemediationRecordResponse]:
    """List status change and fix-verification history for a finding."""
    return finding_service.list_remediation_history(finding_id)
