# Software Architecture Document

**Document ID:** `ARCHITECTURE.md`  
**Phase:** Phase 2 — Architecture Design  
**Date:** 2026-11-26  
**Status:** Baseline Architecture Specification

---

## 1. Architectural Overview & Core Constraints

The platform uses a **modular monolith** architecture built with **Python + FastAPI** on the backend, **SQLite (WAL mode)** for local persistence, **NetworkX** for in-memory asset/finding graph analytics, and **React + TypeScript** for the central local dashboard.

Key architectural constraints enforced by design:
- **No heavyweight infrastructure:** No Kubernetes, microservices, cloud queues, or external distributed databases.
- **Shared Core Across Linux & Windows:** All orchestration, asset modelling, finding normalisation, deduplication, correlation, risk scoring, remediation verification, reporting, and UI code are OS-agnostic.
- **Thin Platform Adapters:** OS differences are isolated behind `PlatformAdapter` (Linux vs. Windows).
- **Controlled Linux Analysis Worker:** Where Windows lacks production-ready native execution (`Zeek` live/full protocol analysis, `EMBA` static firmware analysis), the Windows edition pairs native `Npcap` capture / firmware upload with an optional local/LAN Linux Analysis Worker over authenticated local HTTP/mTLS.

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    UI["React + TypeScript Local Dashboard (15 Screens)"] -->|"HTTPS / REST + SSE"| API["FastAPI Backend API (Auth, RBAC, Validation)"]

    subgraph Core["Shared Python Core Engine"]
        ENV["Environment & Scope Gate"]
        ASSET["Asset Inventory & NetworkX Graph"]
        ORCH["Scan Orchestrator & Worker Pool"]
        NORM["Findings Normaliser"]
        DEDUP["Deduplication & Cross-Layer Correlator"]
        RISK["Explainable Risk-Scoring Engine"]
        REM["Remediation & Fix Verification Manager"]
        REP["Report Generator (PDF / JSON)"]
        AI["Optional Local AI Helper (Disabled by Default, Read-Only)"]
    end

    API --> ENV
    API --> ASSET
    API --> ORCH
    API --> REM
    API --> REP
    API --> AI

    ORCH -->|"Reads Scope & Dispatches Jobs"| NORM
    NORM --> DEDUP
    DEDUP --> ASSET
    DEDUP --> RISK
    RISK --> WRITER["SQLite Single-Writer Queue (WAL Mode)"]
    WRITER --> DB[("Local SQLite DB + Artefact Store")]

    subgraph Adapters["OS Platform Adapter Layer"]
        LIN["LinuxAdapter (libpcap, procfs, nftables/iptables, dpkg/rpm, systemd)"]
        WIN["WindowsAdapter (Npcap/dumpcap, WMI/Registry, Windows Firewall, MSI/Update, WinService)"]
    end

    ORCH --> Adapters
    ASSET --> Adapters

    subgraph Scanners["Isolated Scanner Subprocesses (shell=False)"]
        NAT["Native Cross-Platform: Nmap, Nuclei, Gitleaks, Trivy, Checkov, ZAP, Semgrep/Opengrep"]
        LWRK["Linux Native or Windows->Linux Worker: Zeek (PCAP/Live), EMBA (Static Docker), Binwalk v3"]
    end

    ORCH --> NAT
    ORCH -->|"Local CLI (Linux) or mTLS HTTP (Windows Bridge)"| LWRK
    NAT --> NORM
    LWRK --> NORM
```

---

## 3. Scan Execution Workflow

```mermaid
flowchart LR
    A["1. User Requests Scan"] --> B["2. RBAC & Intrusive Profile Check"]
    B --> C["3. ScopeRule Validation (Deny Out-of-Scope)"]
    C --> D["4. Asset Type & Tool Router (Redundancy Rules)"]
    D --> E["5. Create Ephemeral Sandbox Workspace"]
    E --> F["6. Execute Scanner(s) (shell=False, Timeouts, Limits)"]
    F --> G["7. Untrusted Output Parsing & Secret Masking"]
    G --> H["8. Normalise to Unified Finding Schema"]
    H --> I["9. Deduplicate & Cross-Layer Correlate"]
    I --> J["10. Compute Explainable Risk Score"]
    J --> K["11. Persist via SQLite Writer & Update NetworkX"]
    K --> L["12. Stream Status to Dashboard / Verification Diff"]
```

---

## 4. Repository & Backend Module Structure

The platform follows a vertical-slice monorepo layout separating the backend API/domain core, standalone scanner adapters, OS collectors, Linux analysis worker, shared schemas/contracts, and frontend dashboard:

```text
security-platform/               (workspace root; docs migrated into docs/ in Phase 2)
├── backend/
│   ├── pyproject.toml
│   ├── app/
│   │   ├── main.py              # FastAPI app factory, lifespan, health & router wiring
│   │   ├── api/                 # Thin REST + SSE routers (auth, assets, scopes, scans, findings, reports)
│   │   ├── core/                # Config (PACKAGING_PROFILE, SAST_PROFILE), logging, errors, audit, crypto
│   │   ├── auth/                # Local Argon2id auth, JWT sessions, RBAC ('admin', 'standard')
│   │   ├── assets/              # Asset inventory CRUD, service/repo/firmware linking
│   │   ├── scopes/              # Authorised ScopeRule registry & ScopeGate enforcement
│   │   ├── scans/               # Scan orchestration, tool routing, task state & SSE progress
│   │   ├── findings/            # Normalisation, 6-state lifecycle FSM, evidence masking, ingestion
│   │   ├── correlation/         # Deduplication fingerprints, NetworkX graph & cross-layer correlation
│   │   ├── risk/                # Explainable risk scoring, remediation & fix-verification diffing
│   │   ├── workers/             # Background bounded worker pool, SQLite WAL single-writer queue
│   │   └── reports/             # Report aggregator, PDF/JSON exporters, optional read-only AI helper
│   ├── migrations/              # Alembic / SQLite WAL schema migrations
│   └── tests/                   # Backend unit & vertical-slice API/pipeline integration tests
├── frontend/                    # Built in Phase 6 after core pipeline & scanners are verified
│   ├── package.json
│   └── src/
│       ├── components/          # Shared UI primitives (SeverityBadge, LifecycleBadge, RiskBreakdownCard)
│       ├── pages/               # 15 SRS screens (Login, Overview, Assets, Scans, Findings, Reports, etc.)
│       ├── features/            # Feature state/hooks per domain (auth, assets, scans, findings, remediation)
│       └── services/            # Typed REST & SSE client talking to backend/app/api
├── scanners/                    # Independent scanner adapters (integrated 1-by-1 in Phase 4)
│   ├── base/                    # ScannerAdapter ABC, shell=False runner, output caps & coverage model
│   ├── gitleaks/                # Slice 1: Secret detection + immediate masking/SHA-256 hashing
│   ├── nmap/                    # Slice 2: Host discovery, port & service/version XML parser
│   ├── trivy/                   # Slice 3: Dependency CVEs, container images, rootfs & SBOMs
│   ├── semgrep/                 # Slice 4: SAST (Semgrep CE / Opengrep with open/custom rules)
│   ├── nuclei/                  # Slice 5: Targeted CVE, TLS & exposure JSONL checks
│   ├── zap/                     # Slice 6: Stateful web/API DAST & OpenAPI Automation Framework
│   ├── checkov/                 # Slice 7: Non-container IaC checks (Terraform, K8s, Helm, CFN)
│   ├── zeek/                    # Slice 8: Live Linux / offline PCAP JSON log protocol analysis
│   └── firmware/                # Slice 9: Binwalk v3 triage/fallback & EMBA static-only wrapper
├── collectors/                  # OS-specific platform collectors & host adapters (Phase 7)
│   ├── common/                  # PlatformAdapter ABC, config baseline & drift diffing interfaces
│   ├── linux/                   # libpcap, procfs, netlink/ip, nftables/iptables, dpkg/rpm, systemd
│   └── windows/                 # Npcap/dumpcap, WMI/Registry, Windows Firewall, MSI/HotFix, WinService
├── worker/                      # Controlled Linux Analysis Worker (Phase 7)
│   ├── jobs/                    # Zeek offline PCAP & EMBA static firmware job handlers
│   ├── isolation/               # Container (--network=none, cgroups) & workspace quotas
│   └── communication/           # Authenticated local HTTP/mTLS server & Windows client bridge
├── shared/
│   ├── schemas/                 # Canonical UnifiedFinding, Asset, ScopeRule, ScanTask schemas
│   └── contracts/               # ScannerAdapter, Collector & Worker IPC JSON contracts
├── docs/                        # Phase 1-8 project & release documentation
├── scripts/                     # Linux & Windows dev setup, offline DB bundle & packaging scripts
└── tests/                       # Cross-component E2E, security boundary, offline & OS-parity suites
```

---

## 5. Frontend Architecture (Phase 6 — Built After Execution & Finding Pipeline)

Built with **React 18 + TypeScript + Vite** inside `frontend/src/` and served locally by FastAPI in production builds. Per the vertical-slice roadmap, the frontend is **not** started until the backend orchestration, findings, scanner, and correlation APIs are verified:

- `frontend/src/services/`: Typed REST & SSE API clients matching `shared/schemas/`.
- `frontend/src/features/`: Domain logic for `auth`, `environments`, `assets`, `scans`, `findings`, `remediation`, and `reports`.
- `frontend/src/components/`: Reusable `SeverityBadge`, `LifecycleBadge`, `EvidenceDrawer` (masked secrets only), `RiskBreakdownCard`, and `AssetGraphView`.
- `frontend/src/pages/`: Implements all 15 SRS §6.1 screens (`Login`, `Overview`, `Assets`, `Scan Management`, `Source Code`, `Dependencies`, `Firmware`, `Network`, `Traffic Monitoring`, `API Security`, `Configurations`, `Findings`, `Remediation`, `Reports`, `Settings`).

---

## 6. Platform Adapter Design (Linux vs. Windows)

Both editions execute the identical Python core, exposing OS capabilities through `PlatformAdapter`:

| Capability | `LinuxAdapter` | `WindowsAdapter` |
|---|---|---|
| **Process & System Info** | `/proc` (`psutil` + `/etc/os-release`, kernel sysctls) | Windows APIs via `psutil` + `winreg` / PowerShell CIM (`Get-CimInstance`) |
| **Network Interfaces & Sockets** | `iproute2` / Netlink (`ip -j addr`, `ss -tulnp`) | `Get-NetIPAddress`, `Get-NetTCPConnection` / `psutil` |
| **Firewall Inspection** | Read-only `nft -j list ruleset` / `iptables-save` (fallback) | Read-only `Get-NetFirewallProfile` & `Get-NetFirewallRule` (via `powershell -NoProfile -Command` or Win32 COM `HNetCfg.FwPolicy2`) |
| **Installed Packages & Patches** | `dpkg-query` / `rpm -qa` -> synthetic SBOM/dpkg manifest scanned offline by `Trivy` | Registry Uninstall keys + `Get-HotFix` / WUA COM read-only query -> component list matched via `Trivy` |
| **Packet Capture** | `libpcap` (`tcpdump`/`dumpcap` with `cap_net_raw,cap_net_admin`) or native `zeek -i` | `Npcap` via `dumpcap` (bounded ring-buffer PCAP chunks) -> forwarded to Linux Worker `zeek -r` |
| **Service Management** | `systemd` unit (`secplatform.service`, dedicated `secplatform` user) | Windows Service wrapper (`pywin32` / `NSSM`-style native service host running under dedicated service account) |

---

## 7. Windows-to-Linux Analysis Worker Architecture

To uphold Windows parity without faking native Windows support for Linux-only engines (`Zeek` live/deep analysis and `EMBA` firmware analysis):

1. **Deployment Options:**
   - **Option A (LAN Linux Node):** An existing Ubuntu/Debian server or Raspberry-Pi-class/x86_64 VM on the customer LAN running the `worker/` service.
   - **Option B (Local Hyper-V / VirtualBox Appliance):** A pre-configured minimal Linux VM image running on the Windows host.
2. **Protocol & Security:**
   - Authenticated local HTTP over **TLS / mTLS** (paired via one-time bootstrap token in `Settings`).
   - Endpoints: `GET /health` (capabilities: `zeek`, `emba`, `binwalk`, RAM/disk telemetry), `POST /jobs/zeek-pcap` (multipart bounded PCAP upload -> JSON log bundle), `POST /jobs/firmware` (firmware binary -> EMBA static CSV/JSON bundle).
3. **Graceful Degradation:**
   - If no Linux worker is paired on Windows, `Settings -> Tool Health` and `Reports` explicitly mark Zeek protocol parsing and EMBA deep firmware analysis as **Unavailable (Linux Worker Not Configured)**, while Npcap capture archiving and native Windows scanners remain 100% operational.

---

## 8. Packaging & Deployment Architecture

- **Linux Packaging:** `.deb` (Debian/Ubuntu) and `.rpm` (RHEL/Rocky) packages installing to `/opt/secplatform/`, data in `/var/lib/secplatform/` (SQLite DB, uploads, PCAP ring buffer, offline Trivy/Nuclei DBs), config in `/etc/secplatform/config.toml`, managed by `systemd`.
- **Windows Packaging:** Signed Windows Installer (MSI / Inno Setup) installing to `C:\Program Files\SecPlatform\`, data in `C:\ProgramData\SecPlatform\`, registered as a Windows Service (`SecPlatformService`). Includes the **Guided Prerequisite Wizard** for `Nmap` & `Npcap` (unless built under `PACKAGING_PROFILE=oem_commercial`).
- **Network Binding:** Defaults to `127.0.0.1:8443` (self-signed local HTTPS generated on first boot). Administrators may opt-in to LAN interface binding (`0.0.0.0:8443`) with customer-supplied or local-CA TLS certificates.
