"""Pydantic request and response models for authentication, RBAC, and audit logs."""

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from shared.schemas.enums import UserRole

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")


def _validate_password_strength(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(value) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if value.strip() != value:
        raise ValueError("Password must not have leading or trailing whitespace.")
    return value


class BootstrapAdminRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def _check_username(cls, value: str) -> str:
        if not _USERNAME_RE.match(value):
            raise ValueError("Username may contain only letters, digits, '.', '_' or '-'.")
        return value

    @field_validator("password")
    @classmethod
    def _check_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int
    role: UserRole
    username: str


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=128)
    role: UserRole = UserRole.STANDARD

    @field_validator("username")
    @classmethod
    def _check_username(cls, value: str) -> str:
        if not _USERNAME_RE.match(value):
            raise ValueError("Username may contain only letters, digits, '.', '_' or '-'.")
        return value

    @field_validator("password")
    @classmethod
    def _check_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class UserUpdateRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    id: str
    username: str
    role: UserRole
    is_active: bool
    created_at: str
    last_login_at: str | None = None


class BootstrapStatusResponse(BaseModel):
    bootstrap_required: bool


class AuditLogResponse(BaseModel):
    id: int
    user_id: str | None
    username: str
    action: str
    resource_type: str
    resource_id: str | None
    outcome: str
    details: dict[str, Any]
    created_at: str

    @classmethod
    def from_record(cls, row: Any) -> "AuditLogResponse":
        return cls(
            id=row.id,
            user_id=row.user_id,
            username=row.username,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            details=json.loads(row.details_json or "{}"),
            created_at=row.created_at,
        )
