"""FastAPI dependency providers for authentication, RBAC, and core services."""

from typing import Annotated, cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session, sessionmaker

from app.auth.crypto import decode_access_token
from app.auth.service import AuthService
from app.core.audit import AuditService
from app.core.errors import AuthenticationError, AuthorizationError
from app.workers.db_models import UserRecord
from shared.schemas.enums import UserRole

_BEARER_SCHEME = HTTPBearer(auto_error=False)


def get_auth_service(request: Request) -> AuthService:
    """Return application AuthService singleton."""
    return cast(AuthService, request.app.state.auth_service)


def get_audit_service(request: Request) -> AuditService:
    """Return application AuditService singleton."""
    return cast(AuditService, request.app.state.audit_service)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
AuditServiceDep = Annotated[AuditService, Depends(get_audit_service)]
BearerCredentialsDep = Annotated[HTTPAuthorizationCredentials | None, Depends(_BEARER_SCHEME)]


async def get_current_user(
    request: Request,
    credentials: BearerCredentialsDep,
) -> UserRecord:
    """Validate Bearer JWT and ensure the corresponding user account is still active."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication credentials were not provided.")

    jwt_secret = cast(str, request.app.state.jwt_secret)
    payload = decode_access_token(credentials.credentials, jwt_secret)
    user_id = str(payload["sub"])

    session_factory = cast(sessionmaker[Session], request.app.state.session_factory)
    with session_factory() as session:
        user = session.get(UserRecord, user_id)

    if user is None or not bool(user.is_active):
        raise AuthenticationError("User account is missing or disabled.")
    return user


CurrentUserDep = Annotated[UserRecord, Depends(get_current_user)]


async def require_admin(
    request: Request,
    current_user: CurrentUserDep,
    audit_service: AuditServiceDep,
) -> UserRecord:
    """Enforce administrator RBAC role and audit denied attempts."""
    if current_user.role != UserRole.ADMIN.value:
        await audit_service.log(
            user_id=current_user.id,
            username=current_user.username,
            action="rbac.denied",
            resource_type="endpoint",
            resource_id=request.url.path,
            outcome="denied",
            details={"required_role": UserRole.ADMIN.value, "actual_role": current_user.role},
        )
        raise AuthorizationError("Administrator privileges are required for this action.")
    return current_user


AdminUserDep = Annotated[UserRecord, Depends(require_admin)]
