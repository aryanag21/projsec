"""Initial SQLite schema matching docs/DATABASE_SCHEMA.md.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-11-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("username", sa.String(length=128), nullable=False, unique=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.Column("last_login_at", sa.String(length=64), nullable=True),
        sa.CheckConstraint("role IN ('admin', 'standard')", name="ck_users_role"),
    )

    op.create_table(
        "environments",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("os_platform", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "os_platform IN ('linux', 'windows', 'mixed')", name="ck_environments_platform"
        ),
    )

    op.create_table(
        "scope_rules",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_value", sa.Text(), nullable=False),
        sa.Column("allow_active", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("allow_intrusive", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "target_type IN ('cidr', 'ip', 'hostname', 'url', 'repo_path', "
            "'container_ref', 'firmware_hash', 'nic_interface')",
            name="ck_scope_rules_target_type",
        ),
        sa.UniqueConstraint(
            "environment_id", "target_type", "target_value", name="uq_scope_target"
        ),
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("details_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint("outcome IN ('success', 'denied', 'failure')", name="ck_audit_outcome"),
    )
    op.create_index("idx_audit_created", "audit_logs", ["created_at"])

    op.create_table(
        "assets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_type", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("identifier", sa.Text(), nullable=False),
        sa.Column("os_name", sa.String(length=128), nullable=True),
        sa.Column("os_version", sa.String(length=128), nullable=True),
        sa.Column("exposure", sa.String(length=32), nullable=False, server_default="internal"),
        sa.Column("criticality", sa.String(length=32), nullable=False, server_default="medium"),
        sa.Column("metadata_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("first_seen_at", sa.String(length=64), nullable=False),
        sa.Column("last_seen_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "asset_type IN ('host', 'service', 'repository', 'application', "
            "'api_endpoint', 'container_image', 'firmware_image', 'network_zone')",
            name="ck_assets_type",
        ),
        sa.CheckConstraint(
            "exposure IN ('external', 'dmz', 'internal', 'isolated')",
            name="ck_assets_exposure",
        ),
        sa.CheckConstraint(
            "criticality IN ('critical', 'high', 'medium', 'low')",
            name="ck_assets_criticality",
        ),
        sa.UniqueConstraint("environment_id", "asset_type", "identifier", name="uq_asset_ident"),
    )
    op.create_index("idx_assets_env_type", "assets", ["environment_id", "asset_type"])

    op.create_table(
        "asset_relationships",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "source_asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("relation_type", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("metadata_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "relation_type IN ('runs_on', 'exposes', 'serves', 'builds_into', "
            "'depends_on', 'communicates_with', 'targets_device', 'contained_in_zone')",
            name="ck_asset_rel_type",
        ),
        sa.UniqueConstraint(
            "source_asset_id", "target_asset_id", "relation_type", name="uq_asset_edge"
        ),
    )

    op.create_table(
        "dependencies",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("purl", sa.Text(), nullable=True),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=False),
        sa.Column("is_direct", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("license", sa.String(length=128), nullable=True),
        sa.Column("sbom_artefact_id", sa.String(length=36), nullable=True),
        sa.Column("last_scanned_at", sa.String(length=64), nullable=False),
    )

    op.create_table(
        "config_baselines",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("config_type", sa.String(length=64), nullable=False),
        sa.Column("baseline_hash", sa.String(length=128), nullable=False),
        sa.Column("baseline_json", sa.Text(), nullable=False),
        sa.Column("approved_by", sa.String(length=36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("approved_at", sa.String(length=64), nullable=False),
        sa.Column("last_checked_at", sa.String(length=64), nullable=True),
        sa.Column("drift_detected", sa.Integer(), nullable=False, server_default="0"),
        sa.CheckConstraint(
            "config_type IN ('os_sysctl', 'firewall', 'service_config', "
            "'container_iac', 'db_config')",
            name="ck_config_baseline_type",
        ),
    )

    op.create_table(
        "artefacts",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("artefact_type", sa.String(length=64), nullable=False),
        sa.Column("filename", sa.String(length=256), nullable=False),
        sa.Column("relative_path", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "artefact_type IN ('firmware_bin', 'pcap', 'sbom', 'raw_scan_output', "
            "'pdf_report', 'json_report')",
            name="ck_artefacts_type",
        ),
    )

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("initiated_by", sa.String(length=36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("scan_mode", sa.String(length=32), nullable=False),
        sa.Column("scan_category", sa.String(length=64), nullable=False),
        sa.Column("target_summary", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("coverage_notes", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("started_at", sa.String(length=64), nullable=True),
        sa.Column("completed_at", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "scan_mode IN ('passive', 'safe_active', 'intrusive_approved')",
            name="ck_scans_mode",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'completed_with_warnings', "
            "'failed', 'cancelled')",
            name="ck_scans_status",
        ),
    )
    op.create_index("idx_scans_env_status", "scans", ["environment_id", "status"])

    op.create_table(
        "scan_tasks",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "scan_id",
            sa.String(length=36),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tool_name", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=True),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("execution_host", sa.String(length=32), nullable=False, server_default="local"),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "raw_artefact_id",
            sa.String(length=36),
            sa.ForeignKey("artefacts.id"),
            nullable=True,
        ),
        sa.Column("started_at", sa.String(length=64), nullable=True),
        sa.Column("completed_at", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'timed_out', "
            "'skipped_unavailable', 'cancelled')",
            name="ck_scan_tasks_status",
        ),
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "primary_asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_task_id",
            sa.String(length=36),
            sa.ForeignKey("scan_tasks.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("dedup_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("confidence_tier", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("source_scanner", sa.String(length=64), nullable=False),
        sa.Column("vuln_identifiers", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("location_type", sa.String(length=64), nullable=False),
        sa.Column("location_json", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("risk_explanation", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("first_detected_at", sa.String(length=64), nullable=False),
        sa.Column("last_detected_at", sa.String(length=64), nullable=False),
        sa.Column("resolved_at", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational')",
            name="ck_findings_severity",
        ),
        sa.CheckConstraint(
            "confidence_tier IN ('confirmed', 'scanner_reported', "
            "'inferred', 'requires_validation')",
            name="ck_findings_confidence_tier",
        ),
        sa.CheckConstraint(
            "confidence_score >= 0.0 AND confidence_score <= 1.0",
            name="ck_findings_confidence_score",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'under review', 'confirmed', "
            "'false positive', 'resolved', 'accepted risk')",
            name="ck_findings_status",
        ),
        sa.UniqueConstraint("environment_id", "dedup_fingerprint", name="uq_finding_dedup"),
    )
    op.create_index(
        "idx_findings_env_status_risk", "findings", ["environment_id", "status", "risk_score"]
    )
    op.create_index("idx_findings_asset", "findings", ["primary_asset_id"])
    op.create_index("idx_findings_dedup", "findings", ["dedup_fingerprint"])

    op.create_table(
        "finding_evidence",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_scanner", sa.String(length=64), nullable=False),
        sa.Column(
            "scan_task_id",
            sa.String(length=36),
            sa.ForeignKey("scan_tasks.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("evidence_type", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.String(length=64), nullable=False),
    )

    op.create_table(
        "finding_asset_links",
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("link_role", sa.String(length=64), primary_key=True),
    )

    op.create_table(
        "correlation_groups",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "environment_id",
            sa.String(length=36),
            sa.ForeignKey("environments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("correlation_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("composite_risk", sa.Float(), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.String(length=64), nullable=False),
    )

    op.create_table(
        "correlation_members",
        sa.Column(
            "group_id",
            sa.String(length=36),
            sa.ForeignKey("correlation_groups.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )

    op.create_table(
        "remediation_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("actor_user_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=False),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("action_note", sa.Text(), nullable=False),
        sa.Column(
            "verification_scan_id",
            sa.String(length=36),
            sa.ForeignKey("scans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("verification_result", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "verification_result IS NULL OR verification_result IN "
            "('verified_fixed', 'still_present', 'inconclusive')",
            name="ck_remediation_verification_result",
        ),
    )


def downgrade() -> None:
    op.drop_table("remediation_records")
    op.drop_table("correlation_members")
    op.drop_table("correlation_groups")
    op.drop_table("finding_asset_links")
    op.drop_table("finding_evidence")
    op.drop_index("idx_findings_dedup", table_name="findings")
    op.drop_index("idx_findings_asset", table_name="findings")
    op.drop_index("idx_findings_env_status_risk", table_name="findings")
    op.drop_table("findings")
    op.drop_table("scan_tasks")
    op.drop_index("idx_scans_env_status", table_name="scans")
    op.drop_table("scans")
    op.drop_table("artefacts")
    op.drop_table("config_baselines")
    op.drop_table("dependencies")
    op.drop_table("asset_relationships")
    op.drop_index("idx_assets_env_type", table_name="assets")
    op.drop_table("assets")
    op.drop_index("idx_audit_created", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_table("scope_rules")
    op.drop_table("environments")
    op.drop_table("users")
