"""Pydantic request and response schemas for scan orchestration."""

import json
from typing import Any

from pydantic import BaseModel, Field

from shared.schemas.enums import ScanMode, ScanStatus, ScopeTargetType


class ScanCreateRequest(BaseModel):
    environment_id: str
    asset_id: str
    scan_category: str = Field(min_length=2, max_length=64)
    target_type: ScopeTargetType
    target_value: str = Field(min_length=1, max_length=1024)
    scan_mode: ScanMode = ScanMode.SAFE_ACTIVE
    tools: list[str] | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    wait_for_completion: bool = False


class ScanTaskResponse(BaseModel):
    id: str
    scan_id: str
    tool_name: str
    tool_version: str | None
    asset_id: str | None
    execution_host: str
    status: str
    exit_code: int | None
    error_message: str | None
    started_at: str | None
    completed_at: str | None

    @classmethod
    def from_record(cls, row: Any) -> "ScanTaskResponse":
        return cls(
            id=row.id,
            scan_id=row.scan_id,
            tool_name=row.tool_name,
            tool_version=row.tool_version,
            asset_id=row.asset_id,
            execution_host=row.execution_host,
            status=row.status,
            exit_code=row.exit_code,
            error_message=row.error_message,
            started_at=row.started_at,
            completed_at=row.completed_at,
        )


class ScanResponse(BaseModel):
    id: str
    environment_id: str
    initiated_by: str
    scan_mode: ScanMode
    scan_category: str
    target_summary: str
    status: ScanStatus
    coverage_notes: list[str]
    started_at: str | None
    completed_at: str | None
    created_at: str
    tasks: list[ScanTaskResponse] = Field(default_factory=list)

    @classmethod
    def from_record(cls, row: Any, tasks: list[Any]) -> "ScanResponse":
        return cls(
            id=row.id,
            environment_id=row.environment_id,
            initiated_by=row.initiated_by,
            scan_mode=ScanMode(row.scan_mode),
            scan_category=row.scan_category,
            target_summary=row.target_summary,
            status=ScanStatus(row.status),
            coverage_notes=json.loads(row.coverage_notes or "[]"),
            started_at=row.started_at,
            completed_at=row.completed_at,
            created_at=row.created_at,
            tasks=[ScanTaskResponse.from_record(t) for t in tasks],
        )
