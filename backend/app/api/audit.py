"""Administrator audit-log inspection routes."""

from typing import Annotated

from fastapi import APIRouter, Query, Request

from app.api.deps import AdminUserDep
from app.auth.schemas import AuditLogResponse
from app.core.audit import AuditService

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=list[AuditLogResponse])
async def list_audit_logs(
    request: Request,
    _admin: AdminUserDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    action: Annotated[str | None, Query()] = None,
    outcome: Annotated[str | None, Query()] = None,
) -> list[AuditLogResponse]:
    """Return immutable audit log entries newest-first (administrator only)."""
    with request.app.state.session_factory() as session:
        rows = AuditService.list_logs(
            session, limit=limit, offset=offset, action=action, outcome=outcome
        )
    return [AuditLogResponse.from_record(row) for row in rows]
