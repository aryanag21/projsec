# Implementation Roadmap (8-Phase Vertical-Slice Plan)

**Document ID:** `IMPLEMENTATION_ROADMAP.md`  
**Date:** 2026-11-26  
**References:** [ARCHITECTURE.md](file:///c:/Users/aryan/projects/projsec/docs/ARCHITECTURE.md), [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md), [TESTING_PLAN.md](file:///c:/Users/aryan/projects/projsec/docs/TESTING_PLAN.md)

### Core Execution Strategy
- **Execution & Finding Pipeline First:** Do **not** build the dashboard in early phases, and do **not** integrate all scanners at once.
- **Vertical Slices:** Every phase and scanner integration is implemented, wired end-to-end through the API/storage pipeline, and verified with automated tests before starting the next slice.

---

## Phase 1 — Finalise Requirements and Technical Specifications *(Current Phase)*
- **Functionality:** Complete requirements, dependency validation (with changeable licence/packaging profiles), database/finding schemas, scanner integration contracts, security design, and testing strategy.
- **Files & Modules:** [PROJECT_OVERVIEW.md](file:///c:/Users/aryan/projects/projsec/docs/PROJECT_OVERVIEW.md), [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md), [ARCHITECTURE.md](file:///c:/Users/aryan/projects/projsec/docs/ARCHITECTURE.md), [DATABASE_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/DATABASE_SCHEMA.md), [FINDING_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/FINDING_SCHEMA.md), [SCANNER_INTEGRATION_SPEC.md](file:///c:/Users/aryan/projects/projsec/docs/SCANNER_INTEGRATION_SPEC.md), [SECURITY_DESIGN.md](file:///c:/Users/aryan/projects/projsec/docs/SECURITY_DESIGN.md), `IMPLEMENTATION_ROADMAP.md`, [TESTING_PLAN.md](file:///c:/Users/aryan/projects/projsec/docs/TESTING_PLAN.md).
- **Acceptance Criteria / Exit Condition:** Every initial-release feature has a defined implementation approach, dependencies are reviewed, and Linux/Windows architecture is agreed upon.

---

## Phase 2 — Development Environment and Repository Setup
- **Functionality:** Initialise Git repo/branching, create `security-platform/` directory structure (moving Phase 1 docs cleanly into `docs/`), set up backend & minimal frontend skeletons, SQLite WAL migrations, shared config (`PACKAGING_PROFILE`, `SAST_PROFILE`), structured logging/error handling, automated test runners, Linux/Windows dev scripts, and CI checks.
- **Files & Modules:** `backend/pyproject.toml`, `backend/app/main.py`, `backend/app/core/{config,logging,errors}.py`, `backend/migrations/`, `frontend/package.json` (minimal skeleton only), `shared/schemas/`, `shared/contracts/`, `scripts/{setup_linux.sh,setup_windows.ps1}`, `docs/`, `THIRD_PARTY_NOTICES.md`.
- **Dependencies:** Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic, NetworkX, Node 20 LTS, `pytest`, `ruff`, `mypy`, `vitest`.
- **APIs & Interfaces:** `GET /api/v1/health`, `DatabaseWriter` single-writer queue, CLI migration runner.
- **Expected Behaviour & Tests:** Fresh clone runs setup script, initialises SQLite WAL DB cleanly, starts minimal backend/frontend health endpoints, and passes baseline CI tests on Linux and Windows.
- **Exit Condition:** A developer can clone the repository, run the backend and frontend skeletons, initialise the database, and execute automated tests.
- **Known Limitations:** No domain logic, scanners, or UI screens yet.

---

## Phase 3 — Core Platform Development *(Foundation Pipeline Before Scanners or Dashboard)*

Build and verify each core subsystem as a tested vertical slice over REST API + SQLite before adding real scanners:

### Slice 3.1: Local Authentication, RBAC & Audit Logs
- **Modules:** `backend/app/auth/`, `backend/app/core/audit.py`, `backend/app/api/auth.py`.
- **APIs:** `POST /api/v1/auth/login`, `POST /api/v1/auth/users`, `GET /api/v1/audit-logs`.
- **Tests:** Argon2id password hashing, JWT validation, `admin` vs `standard` RBAC rejection (`403`), immutable `audit_logs`.

### Slice 3.2: Organisation, Environments & Authorised Target Scope (`ScopeGate`)
- **Modules:** `backend/app/scopes/`, `backend/app/api/{environments,scopes}.py`.
- **APIs:** `/api/v1/environments`, `/api/v1/scopes` + `ScopeGate.assert_authorised(...)`.
- **Tests:** CIDR/IP/URL/repo-path subset validation, DNS-rebinding/SSRF checks, intrusive-scan admin approval enforcement.

### Slice 3.3: Asset Inventory & NetworkX Relationship Graph
- **Modules:** `backend/app/assets/`, `backend/app/correlation/graph.py`, `backend/app/api/assets.py`.
- **APIs:** `/api/v1/assets`, `/api/v1/assets/{id}/relationships`, `/api/v1/assets/{id}/graph`.
- **Tests:** Asset & relationship CRUD, NetworkX hydration across simulated restarts.

### Slice 3.4: Scan/Job Orchestration, Unified Finding Schema, Lifecycle FSM & Initial Risk Scoring
- **Modules:** `backend/app/scans/`, `backend/app/workers/`, `backend/app/findings/`, `backend/app/risk/`, `scanners/base/`, `shared/schemas/finding.py`, `backend/app/api/{scans,findings}.py`.
- **APIs:** `POST /api/v1/scans`, `POST /api/v1/scans/{id}/cancel`, `GET /api/v1/scans/{id}/events` (SSE), `GET /api/v1/findings`, `PATCH /api/v1/findings/{id}/status`.
- **Expected Behaviour:** Using a mock/dummy `ScannerAdapter`, an authenticated user registers an environment + scope + asset, triggers a scoped scan job, enforces isolation/timeouts/cancellation, normalises findings into `UnifiedFinding`, transitions all 6 exact lifecycle states (`open`, `under review`, `confirmed`, `false positive`, `resolved`, `accepted risk`), records audit history, and computes initial risk scores.
- **Exit Condition:** You can register an environment, add assets, create a scoped scan job, and store/manage its findings end-to-end—even before integrating actual scanners.

---

## Phase 4 — Scanner Integration *(One Vertical Slice at a Time)*

Each slice includes: `scanners/<tool>/` adapter + input/scope validation + `shell=False` execution & isolation controls + structured output parser + normaliser mapping + failure/malformed-output tests + live fixture integration test.

| Order | Integration | Module & Scope | Slice Exit Verification |
|---|---|---|---|
| **1** | **Gitleaks** | `scanners/gitleaks/` — secret scanning + immediate masking & SHA-256 salted hash (`NFR-30`) | Validates finding normalisation & secret redaction end-to-end against dummy-secret repo fixture. |
| **2** | **Nmap** | `scanners/nmap/` — host discovery, port/service/version detection (`-oX` + `defusedxml`; no overlapping NSE vuln scripts) | Discovers lab host/services, auto-populates `assets` & `asset_relationships`, rejects XXE/out-of-scope CIDRs. |
| **3** | **Trivy** | `scanners/trivy/` — dependency CVEs, container images, Dockerfile misconfigs, CycloneDX/SPDX SBOMs (`--offline-scan`, secret scanner disabled) | Populates `dependencies` & vulnerability findings; conditional `Syft` wrapper only if SBOM validation shows gaps. |
| **4** | **Semgrep** | `scanners/semgrep/` — SAST (`Semgrep CE` or `Opengrep` via `SAST_PROFILE`, audited permissive/custom rules only, `--metrics=off`) | Produces `file_line` SAST findings without secret/IaC overlap or restricted rule redistribution. |
| **5** | **Nuclei** | `scanners/nuclei/` — targeted network, TLS/cert, exposed-service & HTTP CVE JSONL templates (`-no-interactsh`, safe tags default) | Correlates findings to Nmap-discovered `service` assets cleanly. |
| **6** | **OWASP ZAP** | `scanners/zap/` — headless Automation Framework + `Temurin JRE 17/21`, crawling, OpenAPI & safe active DAST | Produces endpoint findings mapped to `api_endpoint`/`application` assets without duplicating Nuclei templates. |
| **7** | **Checkov** | `scanners/checkov/` — gated to Terraform/K8s/Helm/CloudFormation/Bicep (`--skip-framework dockerfile`) | Triggers only when non-container IaC exists; zero overlap with Trivy Dockerfile checks. |
| **8** | **Zeek** | `scanners/zeek/` — live Linux capture or offline PCAP JSON logs (`LogAscii::use_json=T`) flagging cleartext protocols/creds & external IPs | Processes sample PCAPs into masked traffic findings and connection metadata. |
| **9** | **Binwalk / EMBA** | `scanners/firmware/` — `EMBA` static-only Docker (`>= 16 GB` RAM, `--network=none`) + `Binwalk v3` triage / low-RAM fallback | Safely extracts & scans test firmware inside isolation; blocks Zip-slip/symlink traversal & discloses hardware limits. |

- **Exit Condition:** Each scanner executes independently through the platform and converts its output into `UnifiedFinding` records cleanly.

---

## Phase 5 — Correlation and Intelligence Layer
- **Functionality:**
  - Deterministic `dedup_fingerprint` deduplication (`backend/app/correlation/deduplicator.py`) and multi-tool evidence aggregation.
  - Asset-to-service-to-repository/firmware graph enrichment & cross-scanner correlation (`correlator.py`).
  - Full explainable risk prioritisation (`risk/scorer.py` with exposure, KEV exploit bonus, and firewall mitigation deductions).
  - Attack-path and segmentation exposure queries via NetworkX.
  - Actionable remediation recommendations & automated fix verification via targeted rescanning (`risk/verifier.py`, regression reopen from `resolved -> open`).
- **Exit Condition:** The platform connects related findings across layers (e.g., dependency CVE + exposed service + vulnerable endpoint) and explains why an asset deserves priority.

---

## Phase 6 — Dashboard and Reporting
- **Functionality:**
  - Build React + TypeScript UI in `frontend/src/` over verified APIs for all 15 SRS screens: `Login`, `Overview` (org status & risk dashboard), `Assets` (inventory + NetworkX graph visualisation), `Scan Management` (config & SSE progress), `Findings` (unified explorer & filters), `Remediation` (prioritised tasks & verification), `Reports` (PDF/JSON generation with honest coverage disclosures), `Settings` (scopes, users, audit log viewer, tool health, offline DB sync, worker pairing), and domain views (`Source Code`, `Dependencies`, `Firmware`, `Network`, `Traffic Monitoring`, `API Security`, `Configurations`).
  - Implement PDF & JSON reporting engine (`backend/app/reports/`).
  - Optional disabled-by-default read-only local AI summary helper (`backend/app/reports/ai_helper.py`).
- **Exit Condition:** A user can operate the entire platform—from scope setup to PDF report export and fix verification—without touching individual scanner CLIs.

---

## Phase 7 — Cross-Platform and Worker Implementation
- **Functionality:**
  - Implement `collectors/common/`, `collectors/linux/` (`libpcap`, `procfs`, `nftables/iptables`, `dpkg`/`rpm`, `systemd`), and `collectors/windows/` (`Npcap`/`dumpcap`, WMI/Registry, Windows Firewall, MSI/HotFix, Windows Service) for host config, baseline drift, and OS patch checks (`FR-25`, `FR-37–42`).
  - Implement `worker/` Controlled Linux Analysis Worker (`jobs/`, `isolation/`, `communication/`) and Windows-to-worker PCAP & firmware dispatch with graceful degradation when unconfigured.
  - Implement `Npcap` & `Nmap` Guided Prerequisite Wizard (plus optional `oem_commercial` build hook).
  - Implement offline vulnerability DB & template bundle export/import (`Trivy DB`, `Nuclei` templates, `CISA KEV`) and OS-specific resource/permission restrictions.
- **Exit Condition:** Linux and Windows editions operate independently and deliver the exact capabilities advertised in their platform matrices.

---

## Phase 8 — Testing, Security Validation and Release
- **Functionality:** Execute the complete [TESTING_PLAN.md](file:///c:/Users/aryan/projects/projsec/docs/TESTING_PLAN.md) matrix (unit/integration, scanner crash/malformed outputs, Zip-slip/untrusted inputs, scope blocks, privilege boundaries, SQLite backup/recovery, resource exhaustion, Linux/Windows parity, clean install/upgrade/uninstall, air-gapped offline runs), package `.deb`/`.rpm` + Windows Installer, and publish administrator/user guides, licence notices, sample PDF reports, and known limitations.
- **Exit Condition:** Tested, packaged **v1.0** release ready for Linux and Windows.
