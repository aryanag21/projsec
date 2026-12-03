"""Pydantic schemas for environments and authorised scope rules."""

from typing import Literal

from pydantic import BaseModel, Field

from shared.schemas.enums import ScanMode, ScopeTargetType

OsPlatform = Literal["linux", "windows", "mixed"]


class EnvironmentCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    os_platform: OsPlatform = "mixed"


class EnvironmentUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=128)
    description: str | None = Field(default=None, max_length=1000)
    os_platform: OsPlatform | None = None


class EnvironmentResponse(BaseModel):
    id: str
    name: str
    description: str | None
    os_platform: OsPlatform
    created_at: str
    updated_at: str


class ScopeRuleCreateRequest(BaseModel):
    target_type: ScopeTargetType
    target_value: str = Field(min_length=1, max_length=1024)
    allow_active: bool = True
    allow_intrusive: bool = False
    notes: str | None = Field(default=None, max_length=1000)


class ScopeRuleResponse(BaseModel):
    id: str
    environment_id: str
    target_type: ScopeTargetType
    target_value: str
    allow_active: bool
    allow_intrusive: bool
    notes: str | None
    created_by: str
    created_at: str


class ScopeCheckRequest(BaseModel):
    target_type: ScopeTargetType
    target_value: str = Field(min_length=1, max_length=1024)
    scan_mode: ScanMode = ScanMode.SAFE_ACTIVE


class ScopeCheckResponse(BaseModel):
    authorised: bool
    matched_rule_id: str | None
    reason: str
