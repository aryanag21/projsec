"""SQLAlchemy 2.0 ORM definitions matching docs/DATABASE_SCHEMA.md."""

from sqlalchemy import (
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all platform SQLite models."""


class UserRecord(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('admin', 'standard')", name="ck_users_role"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    username: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_login_at: Mapped[str | None] = mapped_column(String(64), nullable=True)


class EnvironmentRecord(Base):
    __tablename__ = "environments"
    __table_args__ = (
        CheckConstraint(
            "os_platform IN ('linux', 'windows', 'mixed')", name="ck_environments_platform"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    os_platform: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


class ScopeRuleRecord(Base):
    __tablename__ = "scope_rules"
    __table_args__ = (
        CheckConstraint(
            "target_type IN ('cidr', 'ip', 'hostname', 'url', 'repo_path', "
            "'container_ref', 'firmware_hash', 'nic_interface')",
            name="ck_scope_rules_target_type",
        ),
        UniqueConstraint("environment_id", "target_type", "target_value", name="uq_scope_target"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_value: Mapped[str] = mapped_column(Text, nullable=False)
    allow_active: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    allow_intrusive: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint("outcome IN ('success', 'denied', 'failure')", name="ck_audit_outcome"),
        Index("idx_audit_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=True
    )
    username: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class AssetRecord(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(
            "asset_type IN ('host', 'service', 'repository', 'application', "
            "'api_endpoint', 'container_image', 'firmware_image', 'network_zone')",
            name="ck_assets_type",
        ),
        CheckConstraint(
            "exposure IN ('external', 'dmz', 'internal', 'isolated')",
            name="ck_assets_exposure",
        ),
        CheckConstraint(
            "criticality IN ('critical', 'high', 'medium', 'low')",
            name="ck_assets_criticality",
        ),
        UniqueConstraint("environment_id", "asset_type", "identifier", name="uq_asset_ident"),
        Index("idx_assets_env_type", "environment_id", "asset_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    identifier: Mapped[str] = mapped_column(Text, nullable=False)
    os_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    exposure: Mapped[str] = mapped_column(String(32), nullable=False, default="internal")
    criticality: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_seen_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_seen_at: Mapped[str] = mapped_column(String(64), nullable=False)


class AssetRelationshipRecord(Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        CheckConstraint(
            "relation_type IN ('runs_on', 'exposes', 'serves', 'builds_into', "
            "'depends_on', 'communicates_with', 'targets_device', 'contained_in_zone')",
            name="ck_asset_rel_type",
        ),
        UniqueConstraint(
            "source_asset_id", "target_asset_id", "relation_type", name="uq_asset_edge"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    source_asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    target_asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class DependencyRecord(Base):
    __tablename__ = "dependencies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    purl: Mapped[str | None] = mapped_column(Text, nullable=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    is_direct: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    license: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sbom_artefact_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_scanned_at: Mapped[str] = mapped_column(String(64), nullable=False)


class ConfigBaselineRecord(Base):
    __tablename__ = "config_baselines"
    __table_args__ = (
        CheckConstraint(
            "config_type IN ('os_sysctl', 'firewall', 'service_config', "
            "'container_iac', 'db_config')",
            name="ck_config_baseline_type",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    config_type: Mapped[str] = mapped_column(String(64), nullable=False)
    baseline_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    baseline_json: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False
    )
    approved_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_checked_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    drift_detected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ArtefactRecord(Base):
    __tablename__ = "artefacts"
    __table_args__ = (
        CheckConstraint(
            "artefact_type IN ('firmware_bin', 'pcap', 'sbom', 'raw_scan_output', "
            "'pdf_report', 'json_report')",
            name="ck_artefacts_type",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    artefact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(256), nullable=False)
    relative_path: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class ScanRecord(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "scan_mode IN ('passive', 'safe_active', 'intrusive_approved')",
            name="ck_scans_mode",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'completed_with_warnings', "
            "'failed', 'cancelled')",
            name="ck_scans_status",
        ),
        Index("idx_scans_env_status", "environment_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    initiated_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False
    )
    scan_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    scan_category: Mapped[str] = mapped_column(String(64), nullable=False)
    target_summary: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    coverage_notes: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    started_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


class ScanTaskRecord(Base):
    __tablename__ = "scan_tasks"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'timed_out', "
            "'skipped_unavailable', 'cancelled')",
            name="ck_scan_tasks_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    execution_host: Mapped[str] = mapped_column(String(32), nullable=False, default="local")
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_artefact_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("artefacts.id"), nullable=True
    )
    started_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)


class FindingRecord(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational')",
            name="ck_findings_severity",
        ),
        CheckConstraint(
            "confidence_tier IN ('confirmed', 'scanner_reported', "
            "'inferred', 'requires_validation')",
            name="ck_findings_confidence_tier",
        ),
        CheckConstraint(
            "confidence_score >= 0.0 AND confidence_score <= 1.0",
            name="ck_findings_confidence_score",
        ),
        CheckConstraint(
            "status IN ('open', 'under review', 'confirmed', "
            "'false positive', 'resolved', 'accepted risk')",
            name="ck_findings_status",
        ),
        UniqueConstraint("environment_id", "dedup_fingerprint", name="uq_finding_dedup"),
        Index("idx_findings_env_status_risk", "environment_id", "status", "risk_score"),
        Index("idx_findings_asset", "primary_asset_id"),
        Index("idx_findings_dedup", "dedup_fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    primary_asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    scan_task_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scan_tasks.id", ondelete="SET NULL"), nullable=True
    )
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    source_scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    vuln_identifiers: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    location_type: Mapped[str] = mapped_column(String(64), nullable=False)
    location_json: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_detected_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_detected_at: Mapped[str] = mapped_column(String(64), nullable=False)
    resolved_at: Mapped[str | None] = mapped_column(String(64), nullable=True)


class FindingEvidenceRecord(Base):
    __tablename__ = "finding_evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    source_scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_task_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scan_tasks.id", ondelete="SET NULL"), nullable=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[str] = mapped_column(String(64), nullable=False)


class FindingAssetLinkRecord(Base):
    __tablename__ = "finding_asset_links"

    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    link_role: Mapped[str] = mapped_column(String(64), primary_key=True)


class CorrelationGroupRecord(Base):
    __tablename__ = "correlation_groups"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    environment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("environments.id", ondelete="CASCADE"), nullable=False
    )
    correlation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    composite_risk: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)


class CorrelationMemberRecord(Base):
    __tablename__ = "correlation_members"

    group_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("correlation_groups.id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )


class RemediationRecord(Base):
    __tablename__ = "remediation_records"
    __table_args__ = (
        CheckConstraint(
            "verification_result IS NULL OR verification_result IN "
            "('verified_fixed', 'still_present', 'inconclusive')",
            name="ck_remediation_verification_result",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id"), nullable=False
    )
    previous_status: Mapped[str] = mapped_column(String(32), nullable=False)
    new_status: Mapped[str] = mapped_column(String(32), nullable=False)
    action_note: Mapped[str] = mapped_column(Text, nullable=False)
    verification_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    verification_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
