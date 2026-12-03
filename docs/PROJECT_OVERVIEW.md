# Project Overview

**Document ID:** `PROJECT_OVERVIEW.md`  
**Version:** 1.0 (Pre-Development Frozen Baseline)  
**Date:** 2026-11-26

---

## 1. Mission & Target Audience

The **Local-First Security Auditing and Assessment Platform** is a cross-platform, on-premise security assessment application built for:
- Small and medium-sized businesses (SMBs).
- Software companies and startups.
- Engineering teams developing software-controlled hardware or IoT devices.

Its goal is to give these organisations a single, practical security console that discovers assets, runs deterministic multi-layer security checks, correlates related weaknesses, prioritises real risks, and verifies fixes—without uploading proprietary source code, firmware, or network captures to cloud services or requiring a dedicated cybersecurity operations team.

---

## 2. Core Principles

1. **Local-First Privacy:** Source code, firmware images, packet captures, inventories, and reports stay inside the customer's network. Internet access is used only optionally for updating local vulnerability databases and templates.
2. **Shared Core, Dual Editions:** Linux and Windows editions share one Python/FastAPI backend, one SQLite database schema, one unified finding model, one correlation/risk engine, and one React/TypeScript dashboard. OS differences live strictly inside platform adapters.
3. **Deterministic Detection:** Vulnerability identification relies on deterministic scanners, static/data-flow rules, SBOM/CVE matching, and protocol inspection—never an LLM as source of truth. Any optional local AI helper is strictly read-only (explaining findings or summarising reports) and disabled by default.
4. **Safety by Design:** Every scan requires an authorised scope; passive monitoring and active testing are strictly separated; default scan profiles are non-destructive; untrusted code/firmware runs in isolated sandboxes; and the platform never modifies production configs or auto-patches systems.
5. **Changeable Licence & Packaging Posture:** External scanners are wrapped behind clean subprocess/API adapters and build-time packaging profiles (`wizard_default`, `oem_commercial`, `open_distribution`) so distribution licences can evolve without changing core code.

---

## 3. Division of Responsibility

### External Open-Source Applications (Scanning Engines)
Integrated as controlled, replaceable tools (see [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md)):
- **Network & Discovery:** `Nmap`, `Nuclei`
- **Passive Traffic:** `Zeek` (+ `libpcap` on Linux / `Npcap` on Windows)
- **Source Code & Secrets:** `Semgrep CE` (or `Opengrep` drop-in), `Gitleaks`
- **Dependencies, Containers & IaC:** `Trivy`, `Checkov` (conditional `Syft`)
- **Firmware (Static):** `EMBA` (static-only profile), `Binwalk v3` (triage/low-RAM fallback)
- **Web & API:** `OWASP ZAP` (+ `Eclipse Temurin JRE`)

### Proprietary Platform Software (Our Core Contribution)
1. **Environment, Scope & Asset Management:** Authorised scope registries, asset inventory, and NetworkX-backed asset relationship graphs.
2. **Safe Scan Orchestration:** Tool selection, scope validation, isolated subprocess execution, resource limits, and fault tolerance.
3. **Findings Normalisation & Deduplication:** Canonical finding format, secret masking/hashing, and cross-tool deduplication.
4. **Cross-Layer Correlation & Explainable Risk Scoring:** Linking code, dependency, firmware, API, host, and traffic findings to shared assets with transparent risk breakdowns.
5. **Remediation & Verification Workflow:** Finding lifecycle tracking (`open`, `under review`, `confirmed`, `false positive`, `resolved`, `accepted risk`), targeted re-scans, and audit history.
6. **Dashboard & Reporting:** Role-based web UI and exportable PDF/JSON assessment reports.

---

## 4. Document Index

| Document | Purpose |
|---|---|
| [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md) | Frozen v1.0 requirements consolidating [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt) and authoritative baseline decisions |
| [DEPENDENCY_SPECIFICATION.md](file:///c:/Users/aryan/projects/projsec/docs/DEPENDENCY_SPECIFICATION.md) | Frozen tool matrix, redundancy rules, OS plans, and changeable licence profiles |
| [ARCHITECTURE.md](file:///c:/Users/aryan/projects/projsec/docs/ARCHITECTURE.md) | System, module, frontend, OS adapter, and Windows-to-Linux worker architecture |
| [DATABASE_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/DATABASE_SCHEMA.md) | SQLite schema, ER model, WAL writer queue, and graph persistence |
| [FINDING_SCHEMA.md](file:///c:/Users/aryan/projects/projsec/docs/FINDING_SCHEMA.md) | Unified finding schema, dedup keys, correlation rules, and risk-scoring algorithm |
| [SCANNER_INTEGRATION_SPEC.md](file:///c:/Users/aryan/projects/projsec/docs/SCANNER_INTEGRATION_SPEC.md) | `ScannerAdapter` contract, CLI/parser specs, and packaging-mode toggles |
| [SECURITY_DESIGN.md](file:///c:/Users/aryan/projects/projsec/docs/SECURITY_DESIGN.md) | Threat model, scope enforcement, isolation, RBAC, secret protection, and AI guardrails |
| [IMPLEMENTATION_ROADMAP.md](file:///c:/Users/aryan/projects/projsec/docs/IMPLEMENTATION_ROADMAP.md) | 8-phase vertical-slice build roadmap (execution & finding pipeline first, scanners 1-by-1, correlation, dashboard, OS/worker, release) |
| [TESTING_PLAN.md](file:///c:/Users/aryan/projects/projsec/docs/TESTING_PLAN.md) | Unit, vertical-slice, OS-parity, security, and packaging test strategy |
| [CHANGELOG.md](file:///c:/Users/aryan/projects/projsec/docs/CHANGELOG.md) | Versioned record of requirement, architecture, and licence decisions |
