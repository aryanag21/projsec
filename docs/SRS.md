# Software Requirements Specification (SRS) — Frozen v1.0 Baseline

**Document ID:** `SRS.md`  
**Version:** 1.1 (Frozen Initial-Release Baseline; supersedes draft conflicts in [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt))  
**Date:** 2026-11-26  
**Status:** **Frozen for Architecture & Implementation** (Licensing & packaging profiles remain configurable per [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md))

---

## 1. Purpose & Baseline Authority

This specification establishes the frozen functional, non-functional, data, interface, safety, and acceptance requirements for **Initial Release (v1.0)** of the **Local-First Security Auditing and Assessment Platform**.

It consolidates [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt) with the **Authoritative Initial-Release Scope and Dependency Decisions**:
- Any capability outside Section 3 and Section 4 of this document is explicitly deferred to post-v1.0 releases.
- External tool selection and overlap rules follow [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md), with packaging/licensing posture isolated so licence terms can be updated without changing core functional requirements.

---

## 2. Intended Users & Roles

| Role | RBAC Tier | Primary Responsibilities |
|---|---|---|
| **Administrator** (Business Owner / IT Admin) | `admin` | Register environments & authorised scopes, manage users/RBAC, approve intrusive scan profiles, manage offline DBs & Linux workers, configure baselines, review reports. |
| **Security Analyst** | `analyst` (or `admin` / `standard` mapped per RBAC) | Execute authorised scans, triage findings, update finding lifecycle states, investigate cross-layer correlations & traffic evidence, verify fixes, export reports. |
| **Developer / Standard Viewer** | `standard` | View assigned repository/dependency/API findings, inspect remediation guidance, record remediation notes, trigger allowed safe re-verification scans within authorised scope. |

> **RBAC Baseline (NFR-07):** Minimum roles `admin` and `standard` (with granular permission flags enabling `analyst` / `developer` profiles without requiring enterprise IdP).

---

## 3. Authoritative Initial-Release Functional Scope

### 3.1 Governance & Scope (`FR-01` – `FR-05`, `FR-AUTH`)
- **FR-01 Environment Registration:** Register organisation/environment metadata, operating systems, CIDR ranges, repositories, firmware artefacts, container targets, and API endpoints.
- **FR-05 Scope Management & Enforcement:** Maintain explicit allowlists (`ScopeRule`) for CIDRs, hostnames/IPs, repository paths, container refs, and URLs. Block active scanning outside registered scope.
- **FR-AUTH Local Authentication & Audit Trail:** Local username/password auth (Argon2id/bcrypt), session/JWT tokens, RBAC (`admin`, `standard`), and immutable audit logs for auth, scope changes, scan launches, intrusive-test approvals, and finding status transitions.

### 3.2 Assets & Relationships (`FR-02` – `FR-04`)
- **FR-02 Asset Discovery:** Discover reachable hosts, IPs, hostnames, open ports, and services within authorised network scopes (`Nmap`).
- **FR-03 Asset Inventory:** Maintain central CRUD inventory of hosts, services, repositories, applications/APIs, containers, and firmware images.
- **FR-04 Asset Relationship Graph:** Track directed relationships (e.g., `repo -> builds -> container/app`, `host -> exposes -> service/port -> serves -> api`, `firmware -> targets -> device_asset`, `asset -> has -> finding`) persisted in SQLite and queried via `NetworkX`.

### 3.3 Code & Supply Chain (`FR-06` – `FR-15`)
- **FR-06–08 Static Source-Code Analysis (SAST):** Scan registered local repositories (`Semgrep CE` with permissive/custom rules or `Opengrep`) for injection, auth/authz, crypto, input/path, and data-exposure weaknesses with repo, file, line, and snippet evidence.
- **FR-09–10 Secret Detection:** Scan repos and config/extracted trees (`Gitleaks`) for API keys, tokens, private keys, passwords, and connection strings; store **masked previews and cryptographic SHA-256 fingerprints**, never raw plaintext secrets.
- **FR-11–14 Dependencies & SBOM:** Identify direct/transitive dependencies, generate CycloneDX/SPDX SBOMs (`Trivy`, conditional `Syft`), and match against local offline CVE databases (`Trivy`).
- **FR-15 Container & IaC Assessment:** Inspect container images and Dockerfiles (`Trivy`) plus cloud/orchestration IaC (`Checkov` for Terraform, K8s, Helm, CloudFormation, Bicep).

### 3.4 Firmware Security — Static Only (`FR-16` – `FR-19`)
- **FR-16–19 Firmware Ingestion, Extraction & Static Checks:** Upload firmware binaries, validate size/format, extract filesystems in isolated Linux/worker environments (`EMBA` static-only profile; `Binwalk v3` for triage/low-RAM fallback), and detect embedded credentials, private keys/certs, vulnerable components, insecure configs/services, unsafe update mechanisms, and exposed debug interfaces. Dynamic emulation is excluded.

### 3.5 Network & Passive Traffic (`FR-20` – `FR-32`)
- **FR-20–24 Network Discovery, Vuln & TLS Checks:** Host/port/service discovery (`Nmap`), safe template-based service/vulnerability/TLS/certificate checks (`Nuclei`), and flagging of risky exposed admin/DB/remote-access services.
- **FR-25–26 Host Firewall & Segmentation Checks:** Inspect local host firewall configurations (`nftables`/`iptables` via Linux adapter; Windows Firewall APIs via Windows adapter) for permissive rules, and compute potential unintended cross-zone communication paths in the `NetworkX` graph where visibility/config data exists.
- **FR-27–32 Passive Traffic Monitoring:** Authorised capture on configured interfaces (`libpcap` on Linux; `Npcap` capture -> offline Linux `Zeek` worker on Windows) to detect plaintext protocols, potential credential/token leakage in cleartext traffic, and external destination metadata (`src/dst`, ports, timestamps, protocol logs).

### 3.6 Web & API Security (`FR-33` – `FR-36`)
- **FR-33–36 API Inventory & Safe DAST:** Register web/API base URLs and OpenAPI specs; run targeted template checks (`Nuclei`) and stateful crawling/OpenAPI passive & safe active DAST (`OWASP ZAP`) for auth/authz flaws, injection, excessive data exposure, TLS, and security headers.

### 3.7 Host Configuration & Patching (`FR-37` – `FR-42`)
- **FR-37–39 Configuration Inspection, Baselines & Drift:** Inspect supported OS, app, DB, container, and firewall configs via OS adapters + IaC/config scanners; store approved baselines; detect and alert on configuration drift.
- **FR-40–42 Installed Software & Patch Availability:** Collect installed OS/application package versions via Linux/Windows adapters, match against offline vulnerability/advisory data (`Trivy` rootfs/SBOM), and prioritise pending patches by severity, exploit info, exposure, and impact.

### 3.8 Core Analysis, Lifecycle, Dashboard & Reporting (`FR-43` – `FR-62`)
- **FR-43 Unified Finding Schema:** Normalise all scanner outputs into one canonical schema (see [FINDING_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/FINDING_SCHEMA.md)).
- **FR-44–45 Deduplication & Cross-Layer Correlation:** Deduplicate multi-tool findings using deterministic identity/location/identifier fingerprints (not naive title matching) and correlate related issues across code, dependencies, firmware, APIs, hosts, and traffic.
- **FR-46–47 Finding Classification & Exact Lifecycle:** Track findings across **exactly six states**:
  - `open`
  - `under review`
  - `confirmed`
  - `false positive`
  - `resolved`
  - `accepted risk`
  *(No additional states may be introduced without formal change approval.)*
- **FR-48 Historical Tracking:** Retain scan runs, status changes, remediation notes, and verification outcomes.
- **FR-49–51 Explainable Risk Prioritisation & Remediation:** Compute transparent, factor-decomposed risk scores (severity, confidence, asset exposure, business impact, exploit availability, compensating controls) and display actionable remediation steps.
- **FR-52 Fix Verification:** Allow targeted re-scans of affected assets/scopes and automatically compare pre/post fingerprints to verify resolution.
- **FR-53–57 Dashboard & PDF/JSON Reporting:** Provide all 15 React dashboard screens (`Login`, `Overview`, `Assets`, `Scan Management`, `Source Code`, `Dependencies`, `Firmware`, `Network`, `Traffic Monitoring`, `API Security`, `Configurations`, `Findings`, `Remediation`, `Reports`, `Settings`) and exportable PDF/JSON reports documenting scope, tools, findings, evidence, remediation, and **explicit scan coverage limitations**.
- **FR-58–62 Dual OS Editions & Local Operation:** Linux edition (`.deb`/`.rpm` + `systemd`) and Windows edition (installer + Windows Service) sharing identical backend analysis/dashboard/storage (SQLite + local artefact store) with zero mandatory cloud dependency.

---

## 4. Non-Functional, Safety & Exclusion Constraints

### 4.1 Non-Functional Targets (from [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt) §5)
- **Performance:** Main overview loads in `<= 5s` (`NFR-01`); background non-blocking scan execution (`NFR-02/03`); incremental result ingestion where supported (`NFR-04`); heavy firmware/traffic jobs isolated from API responsiveness (`NFR-05`).
- **Reliability:** Isolated scanner failures never crash the platform (`NFR-16`); failed/partial scans preserved and logged (`NFR-17/18`); SQLite backup/restore supported (`NFR-19`).
- **Trust & Honesty:** Distinguish `confirmed`, `scanner_reported`, `inferred`, and `requires_validation` (`NFR-20`, Prompt §8); never treat a CVE match alone as proven exploitability; disclose partial scans/missing Linux worker/unextracted firmware honestly.

### 4.2 Mandatory Safety Rules (Prompt §8 & [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt) §10)
- No active scan without matching `ScopeRule` authorisation.
- Strict separation of passive capture vs. safe active vs. intrusive (explicit `admin` approval required).
- Untrusted source code, firmware, and scanner outputs processed in isolated sandboxes with `shell=False` and treated as untrusted data.
- No unrestricted shell access in the dashboard; no AI command execution; no automatic system/firewall/patch modification.

### 4.3 Explicitly Excluded from v1.0 (Scope Lock)
- Advanced ML behavioural anomaly detection.
- Guaranteed zero-day detection.
- Firmware emulation / dynamic firmware execution.
- Full-time continuous EDR or automated containment/incident response.
- Automatic patch installation or production configuration changes.
- Automated offensive exploitation beyond safe assessment checks.
- Enterprise identity governance / IdP federation.
- Cloud-hosted multi-tenant SaaS management.
