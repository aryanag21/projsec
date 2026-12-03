"""Shared scanner adapter and task execution contracts."""

from typing import Any

from pydantic import BaseModel, Field

from shared.schemas.enums import (
    AssetType,
    ConfidenceTier,
    ScanMode,
    ScopeTargetType,
    Severity,
)
from shared.schemas.finding import FindingLocation


class ToolHealthStatus(BaseModel):
    """Availability and version telemetry for an external security tool."""

    tool_name: str
    available: bool
    version: str | None = None
    execution_mode: str = "local"  # local | linux_worker | unavailable
    details: str = ""
    licence_note: str = ""


class ScanTaskRequest(BaseModel):
    """Inputs handed to a ScannerAdapter for one scoped task."""

    task_id: str
    scan_id: str
    environment_id: str
    asset_id: str
    asset_type: AssetType
    target_type: ScopeTargetType
    target_value: str
    scan_mode: ScanMode
    options: dict[str, Any] = Field(default_factory=dict)


class RawFindingRecord(BaseModel):
    """Normaliser-ready output emitted by individual scanner parsers."""

    title: str
    category: str
    severity: Severity
    confidence_tier: ConfidenceTier
    confidence_score: float = Field(ge=0.0, le=1.0)
    source_scanner: str
    vuln_identifiers: list[str] = Field(default_factory=list)
    location: FindingLocation
    evidence_type: str
    evidence_summary: str
    evidence_payload: dict[str, Any] = Field(default_factory=dict)
    description: str
    remediation: str
    raw_secret: str | None = None  # Masked and hashed by normaliser before persistence
    asset_identifier_override: str | None = None
    asset_type_override: AssetType | None = None
    asset_name_override: str | None = None
    discovered_metadata: dict[str, Any] = Field(default_factory=dict)


class DiscoveredDependencyRecord(BaseModel):
    """Software component emitted by SBOM/SCA scanners (Trivy/Syft/EMBA)."""

    purl: str | None = None
    name: str
    version: str
    ecosystem: str
    is_direct: bool = True
    license: str | None = None


class ParsedScannerResult(BaseModel):
    """Structured output returned by ScannerAdapter.parse_output."""

    findings: list[RawFindingRecord] = Field(default_factory=list)
    discovered_assets: list[dict[str, Any]] = Field(default_factory=list)
    discovered_dependencies: list[DiscoveredDependencyRecord] = Field(default_factory=list)
    coverage_notes: list[str] = Field(default_factory=list)
    raw_output_path: str | None = None
