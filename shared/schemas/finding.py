"""Canonical UnifiedFinding and location schemas shared across backend and scanners."""

from typing import Any

from pydantic import BaseModel, Field

from shared.schemas.enums import ConfidenceTier, FindingLifecycleState, Severity


class FindingLocation(BaseModel):
    """Structured target location across code, packages, hosts, APIs, firmware, and traffic."""

    type: str  # file_line, secret, package, port_service, url_endpoint, traffic_flow, config_key
    repository: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    host: str | None = None
    port: int | None = None
    protocol: str | None = None
    endpoint: str | None = None
    http_method: str | None = None
    param_name: str | None = None
    component_name: str | None = None
    component_version: str | None = None
    purl: str | None = None
    config_type: str | None = None
    setting_key: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class FindingEvidenceItem(BaseModel):
    """Sanitised evidence entry supporting a finding."""

    id: str | None = None
    source_scanner: str
    evidence_type: str
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)
    observed_at: str


class RiskExplanation(BaseModel):
    """Transparent factor-by-factor risk score explanation."""

    base_severity: float
    confidence_factor: float
    exposure_multiplier: float
    criticality_multiplier: float
    exploit_bonus: float
    mitigation_deduction: float
    final_score: float
    summary: str


class UnifiedFindingResponse(BaseModel):
    """Canonical finding returned by API endpoints and consumed by reporting/UI."""

    id: str
    environment_id: str
    primary_asset_id: str
    scan_task_id: str | None
    dedup_fingerprint: str
    title: str
    category: str
    severity: Severity
    confidence_tier: ConfidenceTier
    confidence_score: float
    source_scanner: str
    vuln_identifiers: list[str]
    location: FindingLocation
    evidence: list[FindingEvidenceItem]
    description: str
    remediation: str
    status: FindingLifecycleState
    risk_score: float
    risk_explanation: RiskExplanation
    first_detected_at: str
    last_detected_at: str
    resolved_at: str | None = None
