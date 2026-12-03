"""Environment registration and authorised ScopeRule API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Request, status

from app.api.deps import AdminUserDep, AuditServiceDep, CurrentUserDep
from app.scopes.gate import ScopeGate
from app.scopes.schemas import (
    EnvironmentCreateRequest,
    EnvironmentResponse,
    EnvironmentUpdateRequest,
    ScopeCheckRequest,
    ScopeCheckResponse,
    ScopeRuleCreateRequest,
    ScopeRuleResponse,
)
from app.scopes.service import EnvironmentService
from shared.schemas.enums import UserRole

router = APIRouter(prefix="/environments", tags=["environments"])


def get_env_service(request: Request) -> EnvironmentService:
    """Return EnvironmentService singleton."""
    return cast(EnvironmentService, request.app.state.environment_service)


def get_scope_gate(request: Request) -> ScopeGate:
    """Return ScopeGate singleton."""
    return cast(ScopeGate, request.app.state.scope_gate)


EnvServiceDep = Annotated[EnvironmentService, Depends(get_env_service)]
ScopeGateDep = Annotated[ScopeGate, Depends(get_scope_gate)]


@router.get("", response_model=list[EnvironmentResponse])
async def list_environments(
    _user: CurrentUserDep,
    env_service: EnvServiceDep,
) -> list[EnvironmentResponse]:
    """List all registered assessment environments."""
    return env_service.list_environments()


@router.post("", response_model=EnvironmentResponse, status_code=status.HTTP_201_CREATED)
async def create_environment(
    payload: EnvironmentCreateRequest,
    admin: AdminUserDep,
    env_service: EnvServiceDep,
) -> EnvironmentResponse:
    """Register a new assessment environment (administrator only)."""
    return await env_service.create_environment(payload, actor=admin)


@router.get("/{env_id}", response_model=EnvironmentResponse)
async def get_environment(
    env_id: str,
    _user: CurrentUserDep,
    env_service: EnvServiceDep,
) -> EnvironmentResponse:
    """Retrieve environment details by ID."""
    return env_service.get_environment(env_id)


@router.patch("/{env_id}", response_model=EnvironmentResponse)
async def update_environment(
    env_id: str,
    payload: EnvironmentUpdateRequest,
    admin: AdminUserDep,
    env_service: EnvServiceDep,
) -> EnvironmentResponse:
    """Update environment metadata (administrator only)."""
    return await env_service.update_environment(env_id, payload, actor=admin)


@router.delete("/{env_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_environment(
    env_id: str,
    admin: AdminUserDep,
    env_service: EnvServiceDep,
) -> None:
    """Delete an environment and cascade its scope rules/assets (administrator only)."""
    await env_service.delete_environment(env_id, actor=admin)


@router.get("/{env_id}/scopes", response_model=list[ScopeRuleResponse])
async def list_scope_rules(
    env_id: str,
    _user: CurrentUserDep,
    env_service: EnvServiceDep,
) -> list[ScopeRuleResponse]:
    """List authorised target scope rules for an environment."""
    return env_service.list_scope_rules(env_id)


@router.post(
    "/{env_id}/scopes",
    response_model=ScopeRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_scope_rule(
    env_id: str,
    payload: ScopeRuleCreateRequest,
    admin: AdminUserDep,
    env_service: EnvServiceDep,
) -> ScopeRuleResponse:
    """Add an authorised target rule to an environment (administrator only)."""
    return await env_service.add_scope_rule(env_id, payload, actor=admin)


@router.delete("/{env_id}/scopes/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scope_rule(
    env_id: str,
    rule_id: str,
    admin: AdminUserDep,
    env_service: EnvServiceDep,
) -> None:
    """Remove an authorised scope rule (administrator only)."""
    await env_service.delete_scope_rule(env_id, rule_id, actor=admin)


@router.post("/{env_id}/scopes/validate", response_model=ScopeCheckResponse)
async def validate_target_scope(
    env_id: str,
    payload: ScopeCheckRequest,
    user: CurrentUserDep,
    env_service: EnvServiceDep,
    scope_gate: ScopeGateDep,
    audit_service: AuditServiceDep,
) -> ScopeCheckResponse:
    """Dry-run ScopeGate check indicating whether a target & mode are authorised."""
    rules = env_service.get_scope_rule_records(env_id)
    authorised, rule_id, reason = scope_gate.evaluate(
        rules,
        target_type=payload.target_type,
        target_value=payload.target_value,
        scan_mode=payload.scan_mode,
        user_role=UserRole(user.role),
        resolve_dns=False,
    )
    if not authorised:
        await audit_service.log(
            user_id=user.id,
            username=user.username,
            action="scope.validate_denied",
            resource_type="environment",
            resource_id=env_id,
            outcome="denied",
            details={
                "target_type": payload.target_type.value,
                "target_value": payload.target_value,
                "scan_mode": payload.scan_mode.value,
                "reason": reason,
            },
        )
    return ScopeCheckResponse(authorised=authorised, matched_rule_id=rule_id, reason=reason)
