"""Local authentication, first-boot bootstrap, and RBAC user management routes."""

from fastapi import APIRouter, status

from app.api.deps import AdminUserDep, AuthServiceDep, CurrentUserDep
from app.auth.schemas import (
    BootstrapAdminRequest,
    BootstrapStatusResponse,
    LoginRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from shared.schemas.enums import UserRole

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/bootstrap-status", response_model=BootstrapStatusResponse)
async def get_bootstrap_status(auth_service: AuthServiceDep) -> BootstrapStatusResponse:
    """Report whether initial administrator setup is still required."""
    return BootstrapStatusResponse(bootstrap_required=auth_service.is_bootstrap_required())


@router.post(
    "/bootstrap",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def bootstrap_admin(
    payload: BootstrapAdminRequest,
    auth_service: AuthServiceDep,
) -> UserResponse:
    """Create the initial local admin account when no users exist yet."""
    return await auth_service.bootstrap_admin(payload)


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest, auth_service: AuthServiceDep) -> TokenResponse:
    """Authenticate local credentials and issue a signed JWT."""
    return await auth_service.login(payload.username, payload.password)


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: CurrentUserDep) -> UserResponse:
    """Return profile of the currently authenticated user."""
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        role=UserRole(current_user.role),
        is_active=bool(current_user.is_active),
        created_at=current_user.created_at,
        last_login_at=current_user.last_login_at,
    )


@router.get("/users", response_model=list[UserResponse])
async def list_users(
    _admin: AdminUserDep,
    auth_service: AuthServiceDep,
) -> list[UserResponse]:
    """List all local accounts (administrator only)."""
    return auth_service.list_users()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    admin: AdminUserDep,
    auth_service: AuthServiceDep,
) -> UserResponse:
    """Create a new standard or administrator user (administrator only)."""
    return await auth_service.create_user(payload, actor=admin)


@router.patch("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    admin: AdminUserDep,
    auth_service: AuthServiceDep,
) -> UserResponse:
    """Update a user's RBAC role or active flag (administrator only)."""
    return await auth_service.update_user(user_id, payload, actor=admin)
