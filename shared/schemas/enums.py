"""Canonical frozen enumerations shared across backend, scanners, and workers."""

from enum import StrEnum


class UserRole(StrEnum):
    """Local RBAC user roles (SRS NFR-07)."""

    ADMIN = "admin"
    STANDARD = "standard"


class FindingLifecycleState(StrEnum):
    """Exact frozen six-state finding lifecycle (Authoritative Scope §1)."""

    OPEN = "open"
    UNDER_REVIEW = "under review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false positive"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted risk"


class Severity(StrEnum):
    """Canonical finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ConfidenceTier(StrEnum):
    """Verification/confidence tier distinguishing matches from confirmed issues."""

    CONFIRMED = "confirmed"
    SCANNER_REPORTED = "scanner_reported"
    INFERRED = "inferred"
    REQUIRES_VALIDATION = "requires_validation"


class ScanMode(StrEnum):
    """Strict separation between passive, safe-active, and admin-approved intrusive scans."""

    PASSIVE = "passive"
    SAFE_ACTIVE = "safe_active"
    INTRUSIVE_APPROVED = "intrusive_approved"


class ScanStatus(StrEnum):
    """Overall scan execution statuses."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AssetType(StrEnum):
    """Supported asset types in the unified asset inventory."""

    HOST = "host"
    SERVICE = "service"
    REPOSITORY = "repository"
    APPLICATION = "application"
    API_ENDPOINT = "api_endpoint"
    CONTAINER_IMAGE = "container_image"
    FIRMWARE_IMAGE = "firmware_image"
    NETWORK_ZONE = "network_zone"


class AssetExposure(StrEnum):
    """Asset network exposure zones used in risk and attack-path analysis."""

    EXTERNAL = "external"
    DMZ = "dmz"
    INTERNAL = "internal"
    ISOLATED = "isolated"


class AssetCriticality(StrEnum):
    """Business criticality ratings for assets."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RelationType(StrEnum):
    """Directed edge semantics in the asset relationship graph."""

    RUNS_ON = "runs_on"
    EXPOSES = "exposes"
    SERVES = "serves"
    BUILDS_INTO = "builds_into"
    DEPENDS_ON = "depends_on"
    COMMUNICATES_WITH = "communicates_with"
    TARGETS_DEVICE = "targets_device"
    CONTAINED_IN_ZONE = "contained_in_zone"


class ScopeTargetType(StrEnum):
    """Authorised scope entry target types."""

    CIDR = "cidr"
    IP = "ip"
    HOSTNAME = "hostname"
    URL = "url"
    REPO_PATH = "repo_path"
    CONTAINER_REF = "container_ref"
    FIRMWARE_HASH = "firmware_hash"
    NIC_INTERFACE = "nic_interface"


class PackagingProfile(StrEnum):
    """Changeable packaging/licensing distribution profiles."""

    WIZARD_DEFAULT = "wizard_default"
    OEM_COMMERCIAL = "oem_commercial"
    OPEN_DISTRIBUTION = "open_distribution"


class SASTProfile(StrEnum):
    """Changeable SAST engine/ruleset profile complying with rule licensing."""

    SEMGREP_OPEN_RULES = "semgrep_open_rules"
    OPENGREP_OPEN_RULES = "opengrep_open_rules"
    SEMGREP_USER_LOCAL_RULES = "semgrep_user_local_rules"
