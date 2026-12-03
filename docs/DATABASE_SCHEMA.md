# Database Schema Specification

**Document ID:** `DATABASE_SCHEMA.md`  
**Phase:** Phase 2 — Architecture Design  
**Date:** 2026-11-26  
**Engine:** SQLite 3.40+ (WAL mode, `foreign_keys = ON`, `synchronous = NORMAL`)

---

## 1. Storage & Concurrency Architecture

1. **Single-Writer Queue Pattern:** SQLite allows unlimited concurrent readers in `WAL` mode (`PRAGMA journal_mode=WAL;`), while concurrent write transactions across processes/threads risk `SQLITE_BUSY`. All write operations from FastAPI handlers and background scanner ingestion workers are funneled through an in-process **Single-Writer Queue** (`backend/app/workers/db_writer.py`) executing sequential atomic transactions.
2. **Artefact Offloading (`SRS1.txt` §8.3):** Large binary files (uploaded firmware binaries, extracted filesystem trees, raw `.pcap` captures, raw scanner stdout/JSON dumps, and generated PDF reports) are stored on disk under `<DATA_DIR>/artefacts/` with SHA-256 checksums, sizes, and relative paths recorded in SQLite—never as large SQLite BLOBs.
3. **NetworkX Graph Persistence:** Asset and finding relationships are canonically stored in `asset_relationships` and `finding_asset_links`. On backend startup (and incrementally upon graph mutations), `backend/app/correlation/graph.py` hydrates a `networkx.MultiDiGraph` for fast path/impact/segmentation queries.
4. **Backup & Restore (`NFR-19`):** Uses SQLite's online backup API (`sqlite3.Connection.backup()`) paired with optional artefact manifest export so consistent point-in-time snapshots can be taken without stopping the dashboard.

---

## 2. Entity Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ AUDIT_LOGS : performs
    ENVIRONMENTS ||--o{ SCOPE_RULES : defines
    ENVIRONMENTS ||--o{ ASSETS : contains
    ENVIRONMENTS ||--o{ SCANS : schedules
    ASSETS ||--o{ ASSET_RELATIONSHIPS : source
    ASSETS ||--o{ ASSET_RELATIONSHIPS : target
    ASSETS ||--o{ DEPENDENCIES : has
    ASSETS ||--o{ CONFIG_BASELINES : tracks
    SCANS ||--o{ SCAN_TASKS : splits_into
    SCAN_TASKS ||--o{ FINDINGS : produces
    ASSETS ||--o{ FINDINGS : primary_target
    FINDINGS ||--o{ FINDING_EVIDENCE : backed_by
    FINDINGS ||--o{ REMEDIATION_RECORDS : tracks
    FINDINGS ||--o{ CORRELATION_LINKS : groups
    FINDINGS ||--o{ FINDING_ASSET_LINKS : affects
    ASSETS ||--o{ FINDING_ASSET_LINKS : linked_to
```

---

## 3. Core SQLite DDL Specification

### 3.1 Governance, Users & Audit Logs

```sql
CREATE TABLE users (
    id              TEXT PRIMARY KEY,              -- UUIDv4
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,                 -- Argon2id hash
    role            TEXT NOT NULL CHECK (role IN ('admin', 'standard')),
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL,                 -- ISO-8601 UTC
    last_login_at   TEXT
);

CREATE TABLE environments (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT,
    os_platform     TEXT NOT NULL CHECK (os_platform IN ('linux', 'windows', 'mixed')),
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE scope_rules (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    target_type     TEXT NOT NULL CHECK (target_type IN ('cidr', 'ip', 'hostname', 'url', 'repo_path', 'container_ref', 'firmware_hash', 'nic_interface')),
    target_value    TEXT NOT NULL,                 -- e.g. '192.168.10.0/24', 'https://api.local', '/srv/repos/app'
    allow_active    INTEGER NOT NULL DEFAULT 1,    -- 0 = passive only, 1 = safe active allowed
    allow_intrusive INTEGER NOT NULL DEFAULT 0,    -- requires explicit admin flag
    notes           TEXT,
    created_by      TEXT NOT NULL REFERENCES users(id),
    created_at      TEXT NOT NULL,
    UNIQUE (environment_id, target_type, target_value)
);

CREATE TABLE audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT REFERENCES users(id),
    username        TEXT NOT NULL,
    action          TEXT NOT NULL,                 -- e.g. 'scope.create', 'scan.launch_intrusive', 'finding.status_change'
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    outcome         TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    details_json    TEXT NOT NULL DEFAULT '{}',    -- sanitised metadata, never secrets
    created_at      TEXT NOT NULL
);
```

### 3.2 Assets, Graph Edges, Dependencies & Configuration Baselines

```sql
CREATE TABLE assets (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    asset_type      TEXT NOT NULL CHECK (asset_type IN ('host', 'service', 'repository', 'application', 'api_endpoint', 'container_image', 'firmware_image', 'network_zone')),
    name            TEXT NOT NULL,
    identifier      TEXT NOT NULL,                 -- canonical key: IP, repo path, image digest, base URL, firmware sha256
    os_name         TEXT,
    os_version      TEXT,
    exposure        TEXT NOT NULL DEFAULT 'internal' CHECK (exposure IN ('external', 'dmz', 'internal', 'isolated')),
    criticality     TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    metadata_json   TEXT NOT NULL DEFAULT '{}',    -- ports, protocol, repo branch, HTTP method, etc.
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    UNIQUE (environment_id, asset_type, identifier)
);

CREATE TABLE asset_relationships (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    source_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    target_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation_type   TEXT NOT NULL CHECK (relation_type IN ('runs_on', 'exposes', 'serves', 'builds_into', 'depends_on', 'communicates_with', 'targets_device', 'contained_in_zone')),
    confidence      REAL NOT NULL DEFAULT 1.0,
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL,
    UNIQUE (source_asset_id, target_asset_id, relation_type)
);

CREATE TABLE dependencies (
    id              TEXT PRIMARY KEY,
    asset_id        TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    purl            TEXT,                          -- Package URL (pkg:npm/..., pkg:deb/...)
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    ecosystem       TEXT NOT NULL,                 -- npm, pypi, deb, rpm, windows_hotfix, firmware_pkg, etc.
    is_direct       INTEGER NOT NULL DEFAULT 1,
    license         TEXT,
    sbom_artefact_id TEXT,
    last_scanned_at TEXT NOT NULL
);

CREATE TABLE config_baselines (
    id              TEXT PRIMARY KEY,
    asset_id        TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    config_type     TEXT NOT NULL CHECK (config_type IN ('os_sysctl', 'firewall', 'service_config', 'container_iac', 'db_config')),
    baseline_hash   TEXT NOT NULL,
    baseline_json   TEXT NOT NULL,                 -- approved normalised key/value state
    approved_by     TEXT NOT NULL REFERENCES users(id),
    approved_at     TEXT NOT NULL,
    last_checked_at TEXT,
    drift_detected  INTEGER NOT NULL DEFAULT 0
);
```

### 3.3 Scans, Tasks & Artefacts

```sql
CREATE TABLE artefacts (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    artefact_type   TEXT NOT NULL CHECK (artefact_type IN ('firmware_bin', 'pcap', 'sbom', 'raw_scan_output', 'pdf_report', 'json_report')),
    filename        TEXT NOT NULL,
    relative_path   TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE scans (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    initiated_by    TEXT NOT NULL REFERENCES users(id),
    scan_mode       TEXT NOT NULL CHECK (scan_mode IN ('passive', 'safe_active', 'intrusive_approved')),
    scan_category   TEXT NOT NULL,                 -- network, traffic, sast, secrets, dependencies, firmware, api, config, verification
    target_summary  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'completed_with_warnings', 'failed', 'cancelled')),
    coverage_notes  TEXT NOT NULL DEFAULT '[]',    -- JSON list of honest coverage limitations
    started_at      TEXT,
    completed_at    TEXT,
    created_at      TEXT NOT NULL
);

CREATE TABLE scan_tasks (
    id              TEXT PRIMARY KEY,
    scan_id         TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool_name       TEXT NOT NULL,                 -- nmap, nuclei, zeek, semgrep, gitleaks, trivy, checkov, emba, binwalk, zap, host_adapter
    tool_version    TEXT,
    asset_id        TEXT REFERENCES assets(id) ON DELETE SET NULL,
    execution_host  TEXT NOT NULL DEFAULT 'local', -- 'local' or 'linux_worker'
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'timed_out', 'skipped_unavailable', 'cancelled')),
    exit_code       INTEGER,
    error_message   TEXT,
    raw_artefact_id TEXT REFERENCES artefacts(id),
    started_at      TEXT,
    completed_at    TEXT
);
```

### 3.4 Unified Findings, Evidence, Correlations & Remediation History

```sql
CREATE TABLE findings (
    id                  TEXT PRIMARY KEY,
    environment_id      TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    primary_asset_id    TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_task_id        TEXT REFERENCES scan_tasks(id) ON DELETE SET NULL,
    dedup_fingerprint   TEXT NOT NULL,             -- deterministic SHA-256 key (see FINDING_SCHEMA.md)
    title               TEXT NOT NULL,
    category            TEXT NOT NULL,             -- sqli, secret_exposure, cve, tls_weakness, plaintext_traffic, iac_misconfig, firmware_cred, config_drift, etc.
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    confidence_tier     TEXT NOT NULL CHECK (confidence_tier IN ('confirmed', 'scanner_reported', 'inferred', 'requires_validation')),
    confidence_score    REAL NOT NULL CHECK (confidence_score >= 0.0 AND confidence_score <= 1.0),
    source_scanner      TEXT NOT NULL,
    vuln_identifiers    TEXT NOT NULL DEFAULT '[]', -- JSON array: CVE-..., CWE-..., GHSA-...
    location_type       TEXT NOT NULL,              -- file_line, port_service, url_endpoint, package, firmware_path, traffic_flow, config_key
    location_json       TEXT NOT NULL,              -- structured location object
    description         TEXT NOT NULL,
    remediation         TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'under review', 'confirmed', 'false positive', 'resolved', 'accepted risk')),
    risk_score          REAL NOT NULL DEFAULT 0.0,  -- 0.0 - 100.0
    risk_explanation    TEXT NOT NULL DEFAULT '{}', -- JSON factor breakdown
    first_detected_at   TEXT NOT NULL,
    last_detected_at    TEXT NOT NULL,
    resolved_at         TEXT,
    UNIQUE (environment_id, dedup_fingerprint)
);

CREATE TABLE finding_evidence (
    id              TEXT PRIMARY KEY,
    finding_id      TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    source_scanner  TEXT NOT NULL,
    scan_task_id    TEXT REFERENCES scan_tasks(id) ON DELETE SET NULL,
    evidence_type   TEXT NOT NULL,                 -- code_snippet, masked_secret, http_trace, packet_meta, cve_match, config_diff
    summary         TEXT NOT NULL,
    payload_json    TEXT NOT NULL,                 -- strictly sanitised/masked
    observed_at     TEXT NOT NULL
);

CREATE TABLE finding_asset_links (
    finding_id      TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    asset_id        TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    link_role       TEXT NOT NULL,                 -- primary, upstream_repo, exposed_service, affected_host
    PRIMARY KEY (finding_id, asset_id, link_role)
);

CREATE TABLE correlation_groups (
    id              TEXT PRIMARY KEY,
    environment_id  TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    correlation_type TEXT NOT NULL,                -- code_to_endpoint, dependency_to_container_to_host, firmware_to_device_traffic, secret_to_live_service
    title           TEXT NOT NULL,
    rationale       TEXT NOT NULL,                 -- explainable why these findings are linked
    composite_risk  REAL NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE correlation_members (
    group_id        TEXT NOT NULL REFERENCES correlation_groups(id) ON DELETE CASCADE,
    finding_id      TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, finding_id)
);

CREATE TABLE remediation_records (
    id              TEXT PRIMARY KEY,
    finding_id      TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    actor_user_id   TEXT NOT NULL REFERENCES users(id),
    previous_status TEXT NOT NULL,
    new_status      TEXT NOT NULL,
    action_note     TEXT NOT NULL,
    verification_scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    verification_result  TEXT CHECK (verification_result IN ('verified_fixed', 'still_present', 'inconclusive', NULL)),
    created_at      TEXT NOT NULL
);
```

---

## 4. Essential Indexes

```sql
CREATE INDEX idx_findings_env_status_risk ON findings(environment_id, status, risk_score DESC);
CREATE INDEX idx_findings_asset ON findings(primary_asset_id);
CREATE INDEX idx_findings_dedup ON findings(dedup_fingerprint);
CREATE INDEX idx_assets_env_type ON assets(environment_id, asset_type);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);
CREATE INDEX idx_scans_env_status ON scans(environment_id, status);
```
