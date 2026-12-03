# Dependency and Integration Specification

**Document ID:** `DEPENDENCY_SPECIFICATION.md`  
**Phase:** Phase 1 — Requirements and Dependency Validation  
**Date:** 2026-11-26  
**Status:** **FROZEN BASELINE (Requirements & Tool Selection Frozen; Licensing/Distribution Profiles Changeable)**  
**Baseline References:** [SRS1.txt](file:///c:/Users/aryan/projects/projsec/docs/SRS1.txt), [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), Project Master Instructions, Authoritative Initial-Release Scope and Dependency Decisions.

---

## 1. Purpose and Freeze Policy

This specification defines the **frozen** external security applications, OS compatibility boundaries, redundancy resolutions, installation plans, and integration contracts for **Initial Release (v1.0)**.

### Freeze & Licence Changeability Policy
- **Frozen:** The functional toolset, responsibility boundaries, redundancy exclusions (`Grype` excluded; `Syft`/`Binwalk v3`/`Checkov`/`EMBA` conditionally scoped), CLI/file integration contracts, and Windows-to-Linux worker architecture are frozen for Phase 2 and Phase 4 implementation.
- **Changeable at Packaging/Legal Review Time:** Licence posture and distribution packaging (`prerequisite_wizard` vs. `oem_bundled` vs. `open_source_distribution`, and `Semgrep CE + open/custom rules` vs. `Opengrep` vs. `user-fetched rules`) are decoupled from the core engine via declarative packaging profiles and `ScannerAdapter` configuration. Changing a tool's distribution mode or acquiring OEM/commercial licences updates packaging scripts and `THIRD_PARTY_NOTICES.md` without requiring architectural changes.
- **Finding lifecycle states** remain strictly: `open`, `under review`, `confirmed`, `false positive`, `resolved`, `accepted risk`.

---

## 2. Complete Candidate Dependency Matrix

> **Note on Versions:** Versions listed below reflect verified upstream releases as of November 2026 and represent the proposed pinning baseline. Exact lockfiles, SHA-256 digests, and OS package pins will be frozen during Phase 2 repository setup.

| Tool | Version | Purpose | Input | Output | Integration | Linux Support | Windows Support | Runtime Requirements | Licence | Distribution Model | Overlap | Decision |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Nmap** (`nmap/nmap`) | `7.993` | Host discovery, port scanning, service & OS/version detection (NSE limited to safe discovery/banner scripts) | Authorised IP/CIDR/hostname targets from scope registry | XML (`-oX`) | Managed CLI subprocess | Native (package manager / binary) | Native (requires Npcap driver) | `libpcap` (Linux); **Npcap** (Windows) | **NPSL** (Nmap Public Source License; custom GPLv2-derived with commercial redistribution restrictions) | **Separately installed** via installation wizard (or **Bundled** only with Nmap OEM Licence) | NSE vuln scripts overlap with Nuclei | **Include** (discovery/service ID only; disable overlapping NSE vuln scripts) |
| **Npcap** (`npcap.com`) | Pin exact verified release at packaging (current `1.x` series) | Windows raw packet capture & raw socket support for Nmap | Authorised Windows NIC interface | Live packet stream / PCAP file (via `dumpcap`/capture adapter) | System driver + capture CLI (`dumpcap` / Npcap API) | Unsupported (use `libpcap` natively) | Native kernel driver (NDIS 6 LWF) | Windows Administrator privilege for installation & capture | **Proprietary EULA** (free edition capped at 5 systems, no redistribution) | **Separately installed** by customer via setup wizard (or **Bundled** only with **Npcap OEM** Redistribution Licence) | None on Windows (`libpcap` on Linux) | **Include (Windows Capture Prerequisite)** |
| **Nuclei** (`projectdiscovery/nuclei` + `nuclei-templates`) | Engine `v3.11.1`; templates pinned (`v10.4.x` tag) | Template-based network, TLS, exposed-panel, misconfiguration, and targeted HTTP/API CVE checks | Authorised host:port / URL list, safe template tag allowlist | JSON Lines (`-jsonl`), optional SARIF (`-sarif-export`) | Managed CLI subprocess | Native (static Go binary) | Native (static Go binary) | None (single binary + offline template cache) | **MIT** (Engine & `nuclei-templates`) | **Bundled** (templates synced via offline bundle or optional local update) | Overlaps with Nmap NSE and ZAP HTTP passive/active checks | **Include** (targeted CVE/TLS/exposure templates; exclude heavy fuzzing) |
| **Zeek** (`zeek/zeek`) | `v9.0.1` (LTS) | Passive network protocol parsing, connection metadata, cleartext protocol & credential/data-leakage detection | Live NIC (Linux) or offline `.pcap` file (Linux & Windows-worker pipeline) | Structured JSON logs (`LogAscii::use_json = T` / `policy/tuning/json-logs.zeek`) | Managed CLI/daemon subprocess (`zeek -i` on Linux; `zeek -r` offline) | Native (first-class live capture & offline PCAP) | **External Worker** (offline PCAP via managed Linux VM/container worker; native Windows live capture NOT supported) | Native Linux packages (or Linux VM/container worker for Windows) | **BSD 3-Clause** | **Separately installed / Bundled** on Linux; **External Worker** on Windows | None (sole passive protocol analysis engine) | **Include** (live/offline on Linux; offline PCAP worker on Windows) |
| **Semgrep CE** (`semgrep/semgrep`) | `v1.186.0` | Multi-language Static Application Security Testing (SAST) for code vulnerabilities | Local repository working tree (isolated read-only copy) | JSON (`--json`) / SARIF (`--sarif`) | Managed CLI subprocess | Native (Python/OCaml core binary) | Native (may require code-signing / Smart App Control allowlist for `semgrep-core.exe`) | Python 3.x + bundled `semgrep-core` | **Engine:** **LGPL 2.1**. **Official `semgrep-rules`:** **Semgrep Rules License v1.0** (anti-redistribution / anti-commercial-product clause) | **Engine:** Bundled or pip-managed (with LGPL attribution & relinkability). **Rules:** Must NOT bundle `semgrep-rules`; use **Apache-2.0/MIT/custom rules** or **Opengrep** open rules, or user-fetched internal rules | Secret rules overlap with Gitleaks; IaC rules overlap with Checkov | **Conditional Include** (SAST only; disable secret/IaC overlap; rule-pack licence strategy must be approved) |
| **Gitleaks** (`gitleaks/gitleaks`) | `v8.30.1` | Dedicated secret & credential detection across repositories, commit histories, and extracted config trees | Local repo path or extracted directory | JSON (`--report-format json`) / SARIF | Managed CLI subprocess (values masked/hashed before DB persistence) | Native (static Go binary) | Native (static Go binary) | None (Git CLI optional for history mode) | **MIT** | **Bundled** | Overlaps with Trivy & Semgrep secret scanning | **Include** (primary secret scanner) |
| **Trivy** (`aquasecurity/trivy`) | `v0.71.1` | Dependency CVE scanning, container image analysis, rootfs/OS package scanning, Dockerfile/basic IaC & SBOM export | Repo path, lockfiles, container tar/image, rootfs directory | JSON (`--format json`), CycloneDX/SPDX SBOM | Managed CLI subprocess (`--skip-db-update` in offline mode) | Native (static Go binary) | Native (static Go binary) | Local Trivy vulnerability DB (~offline tar/OCI bundle) | **Apache 2.0** | **Bundled** | Overlaps heavily with Syft, Grype, Checkov, and Gitleaks | **Include** (primary unified CVE, container, rootfs & basic config engine; disable Trivy secret scanner when Gitleaks runs) |
| **Syft** (`anchore/syft`) | `v1.57.0` | Dedicated high-fidelity Software Bill of Materials (SBOM) generation | Directory, archive, container image, rootfs | CycloneDX JSON, SPDX JSON, Syft JSON (`-o`) | Managed CLI subprocess | Native (static Go binary) | Native (static Go binary) | None | **Apache 2.0** | **Bundled** (if selected) | Overlaps with Trivy SBOM generation | **Conditional Include** (include only if Phase 1 validation finds ecosystems where Syft SBOM coverage exceeds Trivy; otherwise consolidate onto Trivy) |
| **Grype** (`anchore/grype`) | `v0.122.1` | Vulnerability matching against Syft SBOMs and filesystems | Syft SBOM JSON or directory/image | JSON (`-o json`) / SARIF | Managed CLI subprocess | Native (static Go binary) | Native (static Go binary) | Separate Grype vulnerability DB | **Apache 2.0** | N/A | Near-complete overlap with Trivy CVE matching | **Exclude** from v1.0 to avoid duplicate CVE scans and maintaining two vulnerability DBs |
| **Checkov** (`bridgecrewio/checkov`) | `3.4.6` | Deep Infrastructure-as-Code (IaC) policy & graph analysis (Terraform, K8s, Helm, CloudFormation, Bicep) | IaC directory / manifest files | JSON (`-o json`) / SARIF (`-o sarif`) | Managed CLI subprocess | Native (`pip` / isolated venv) | Native (`pip` / isolated venv) | Python 3.x (heavy transitive dependency tree) | **Apache 2.0** | **Bundled** in dedicated isolated Python venv (or separately installed) | Overlaps with Trivy IaC misconfig checks | **Conditional Include** (run *only* when Terraform/K8s/Helm/CFN/Bicep files are detected; let Trivy handle Dockerfiles/containers) |
| **EMBA** (`e-m-b-a/emba`) | `v2.0.2-big-2k` (`v2.0.x`) | Comprehensive static firmware extraction, component/CVE lookup, embedded credentials, keys/certs & config checks | Uploaded firmware binary (static-only profile; emulation disabled) | Structured CSV, JSON/JSONL logs (`html_report` artefacts optional) | Isolated Docker container subprocess via CLI wrapper | Native **via Docker** (x86_64 Linux) | **External Worker** (requires Linux VM/remote Linux worker; no native Windows support) | **Docker Engine**, x86_64 Linux, **16 GB+ RAM, 8+ CPU cores, 30–100 GB disk** | **GPL-3.0** | **External isolated container / user-provisioned Linux worker** (requires legal review if pre-packaged in commercial appliance) | Uses Binwalk, CVE/secret tools internally | **Conditional Include** (Linux/external worker static-only mode; requires host hardware >= 16 GB RAM or graceful capability downgrade) |
| **Binwalk v3** (`ReFirmLabs/binwalk`) | `v3.1.0` | Fast firmware signature identification, entropy analysis & lightweight recursive extraction | Uploaded firmware binary | JSON (`-l <file>.json`) + extracted directory (`-e -M -C`) | Managed CLI subprocess | Native (Rust binary + system extractors like `unsquashfs`) | **Limited** (Rust binary runs, but extraction fails on unprivileged symlinks & missing native `unsquashfs`/`jefferson`/`ubi_reader`) | Extraction utilities (`p7zip`, `squashfs-tools`, etc. on Linux) | **MIT** | **Bundled** (Linux) / **External Worker** (Windows) | Fully subsumed inside EMBA's preprocessing phase | **Conditional Include** (DO NOT run in parallel with EMBA; use *only* as fast pre-screening/entropy check or lightweight fallback on hosts < 16 GB RAM where EMBA cannot run) |
| **OWASP ZAP** (`zaproxy/zaproxy`) | `v2.17.0` | Stateful web/API crawling, OpenAPI/Swagger import, passive & safe active DAST checks | Authorised base URL, OpenAPI spec, auth config | JSON report / SARIF (via ZAP Automation Framework + report add-on) or REST API | Managed headless daemon / Automation Framework CLI (`zap.sh -cmd`) | Native | Native | **Java 17+ JRE** (e.g., **Eclipse Temurin 17/21 LTS**) | **Apache 2.0** | **Bundled** (or separately installed with Temurin JRE) | Overlaps with Nuclei HTTP templates | **Include** (stateful crawling, OpenAPI, injection & authz DAST; disable overlapping static CVE checks covered by Nuclei) |
| **Eclipse Temurin JRE** (`adoptium/temurin17-binaries`) | `17 LTS` or `21 LTS` | Headless Java runtime required to execute OWASP ZAP | N/A | N/A | Local runtime dependency for ZAP subprocess | Native | Native | None | **GPLv2 + Classpath Exception (CPE)** | **Bundled** (private JRE for ZAP; CPE explicitly permits commercial bundling without GPL taint) | None | **Include** (required by ZAP) |
| **osquery** *(Reference Candidate)* | `5.x` (if later approved) | Cross-platform SQL inspection of OS configs, firewall, installed software/patches | SQL queries | JSON | CLI (`osqueryi --json`) | Native | Native | None | **Apache 2.0** | Evaluative only (not in Section 4 baseline) | Partial overlap with custom OS adapters | **Exclude from mandatory v1.0 bundle / Document as Recommended Option** for `FR-25`, `FR-37–42` |

---

## 3. Redundancy & Integration Decisions (Mandatory §3 Resolutions)

### 3.1 Trivy vs. Syft vs. Grype
- **Decision:** **Trivy** is the primary engine for dependency CVEs, container images, rootfs/OS package scanning, and Dockerfile/basic container config checks. **Grype is excluded** from v1.0. **Syft** is marked **Conditional** (kept only if validation shows CycloneDX/SPDX edge-case gaps in Trivy; otherwise Trivy's native `--format cyclonedx` / `--format spdx-json` satisfies `FR-13`).
- **Rationale:** Running both Trivy and Grype on the same target produces near-identical CVE findings under different metadata structures and forces an SMB host to download, store, and verify two separate multi-hundred-MB vulnerability databases offline. Our `ScannerAdapter` interface keeps Grype cleanly pluggable for future releases if needed.

### 3.2 Nmap vs. Nuclei
- **Decision:** **Nmap** executes *only* host discovery, TCP/UDP port scanning, and service/banner/version detection (`-sV`, safe discovery scripts, `-oX`). **Nuclei** executes *only* template-based vulnerability, TLS/cipher/certificate, exposed admin panel, and targeted service checks (`-jsonl`).
- **Rationale:** Nmap's `vuln` NSE category duplicates Nuclei templates with less structured JSON output and noisier timeouts.

### 3.3 Nuclei vs. OWASP ZAP
- **Decision:** Clear boundary by test type:
  - **Nuclei** runs first as a fast, stateless pass for known CVEs, TLS/certificate posture, exposed debug/actuator/metrics endpoints, and security header checks.
  - **OWASP ZAP** runs stateful web/API DAST: spidering/AJAX crawling, OpenAPI/Swagger definition ingestion, authenticated session handling, passive response inspection, and safe active checks (SQLi/XSS/IDOR/authz probes). ZAP's template-like static checks that duplicate Nuclei are disabled in the ZAP scan policy.

### 3.4 Semgrep vs. Gitleaks (and Rules Licensing)
- **Decision:** **Gitleaks** is the single primary secret scanner for repositories, git history, and extracted config/firmware directories. Semgrep's secret-detection rules and Trivy's secret scanner are **disabled** during normal repository scans to prevent duplicate secret findings at the source.
- **Semgrep Rule Licensing Resolution:**
  - The Semgrep CE engine (`LGPL 2.1`) may be invoked as an external CLI process.
  - **Official `semgrep-rules` (`Semgrep Rules License v1.0`) MUST NOT be bundled or redistributed** inside a commercial product.
  - **Selected Strategy (for approval):** Bundle **only** permissively licensed / custom-authored YAML rules (Apache-2.0 / MIT / `opengrep-rules` pre-relicensing permissive baseline audited per rule file) *or* evaluate **Opengrep** (LGPL 2.1 fork) as a drop-in CLI engine paired with audited Apache-2.0/MIT rule packs. If a customer wants official Semgrep Registry rules for *internal use*, the setup wizard may let the customer pull them directly from upstream under their own acceptance of Semgrep's terms—never pre-packaged by us.

### 3.5 EMBA vs. Binwalk v3
- **Decision:** **Do not run Binwalk and EMBA redundantly on the same firmware image.**
  - On capable Linux hosts / external Linux analysis workers (`>= 16 GB RAM`, Docker available), **EMBA** runs in **static-only profile** (emulation modules disabled, respecting v1.0 scope exclusion of dynamic emulation) as the primary firmware pipeline.
  - **Binwalk v3** (`MIT`) is retained conditionally **only** for (a) instant pre-upload/pre-scan metadata & entropy triage (`binwalk3 -l`), or (b) lightweight static extraction + `Gitleaks`/`Trivy` scanning on resource-constrained SMB machines (`< 16 GB RAM`) where EMBA cannot safely execute without OOM failures.

### 3.6 Trivy vs. Checkov
- **Decision:** Route by file/artefact type in the orchestrator:
  - **Trivy** handles container images, `Dockerfile`, `docker-compose`, and OS/rootfs packages.
  - **Checkov** runs *only* when cloud/orchestration IaC manifests are present (`.tf`, `.tfvars`, CloudFormation YAML/JSON, Kubernetes/Helm charts, Bicep, Ansible). Trivy's overlapping IaC checks for those directories are skipped (`--scanners vuln` instead of `misconfig`) when Checkov covers them.

---

## 4. Final Selected vs. Excluded Dependencies

### 4.1 Final Selected Initial-Release Stack
1. **Core Platform (Our Code):** Python 3.11/3.12 + FastAPI, SQLite (WAL mode), NetworkX, React + TypeScript, ReportLab/WeasyPrint (for PDF export—to be pinned in Phase 2).
2. **Primary Scanners (Core):** `Nmap` (+ `Npcap` on Windows), `Nuclei` (+ MIT `nuclei-templates`), `Zeek` (native Linux / external Linux worker on Windows), `Gitleaks`, `Trivy`, `OWASP ZAP` (+ `Eclipse Temurin JRE 17/21 LTS`).
3. **Conditional / Profile-Gated Scanners:** `Semgrep CE` (with audited permissive/custom YAML rules or `Opengrep` replacement), `Checkov` (IaC-present repos only), `EMBA` (static-only Docker mode on >=16 GB Linux/worker), `Binwalk v3` (lightweight triage / low-RAM fallback only), `Syft` (only if Trivy SBOM gaps are proven).

### 4.2 Deliberately Excluded Dependencies
| Candidate | Reason for Exclusion in v1.0 |
|---|---|
| **Grype** | Redundant with Trivy CVE matching; adds a second multi-hundred-MB offline vulnerability DB and duplicate findings. |
| **Official `semgrep-rules` bundle** | Governed by Semgrep Rules License v1.0, which prohibits bundling/redistribution in commercial security products. |
| **EMBA Qemu/Dynamic Emulation Modules** | Explicitly excluded from initial-release scope (no firmware emulation) and requires high RAM/CPU overhead. |
| **Wazuh** | Full SIEM/XDR/OpenSearch stack violates lightweight SMB constraints (`SRS1.txt` §2.3.8) and carries Wazuh License v4.2 restrictions. |
| **OWASP DefectDojo** | Django/Celery/PostgreSQL stack; studied for data-model/dedup inspiration only, not embedded. |
| **OASM (`open-asm`)** | GPL-3.0 NestJS/Redis/BullMQ external ASM stack; studied for architecture reference only. |
| **osquery** *(Deferred / Conditional Note)* | Not in the authoritative 13-tool list; documented as a strong candidate for host config/patch (`FR-25`, `FR-37–42`) if custom Python OS adapters prove insufficient during Phase 2 design. |

---

## 5. Licence and Redistribution Risk Assessment (5-Category Classification)

| Category | Meaning | Dependencies | Required Controls |
|---|---|---|---|
| **1. Permissive & Bundling-Safe** | MIT / BSD / Apache 2.0 with minimal attribution | `Nuclei` (MIT), `Gitleaks` (MIT), `Binwalk v3` (MIT), `Zeek` (BSD-3), `Trivy` (Apache-2.0), `Syft` (Apache-2.0), `Checkov` (Apache-2.0), `OWASP ZAP` (Apache-2.0) | Include `THIRD_PARTY_NOTICES.md` & licence texts in installer/docs. |
| **2. Permissive with Specific Attribution / Exception Rules** | Requires exact notice retention or Classpath Exception verification | **Eclipse Temurin JRE** (GPLv2 + Classpath Exception) | Bundle unmodified Temurin JRE in a private subfolder for ZAP; retain GPLv2+CPE licence & copyright notices; do not modify JVM source. |
| **3. Copyleft / Source-Disclosure Implications (Legal Review Required)** | LGPL / GPL obligations triggered by linking or redistribution | **Semgrep CE** (LGPL 2.1), **EMBA** (GPL-3.0) | Invoke strictly as separate OS/container subprocesses over CLI/files (never link into proprietary Python modules). For LGPL 2.1 (`Semgrep CE`), preserve user ability to swap/upgrade the LGPL binary and provide attribution/source offer. Obtain legal review before bundling EMBA images in commercial media (prefer customer-pulled official container or optional add-on installer). |
| **4. Proprietary or OEM Licensing Required** | Commercial bundling prohibited under standard licence | **Nmap** (NPSL), **Npcap** (Proprietary EULA) | **Without OEM:** Do NOT bundle in commercial installer; use a **Guided Prerequisite Wizard** where the customer downloads/installs Nmap & Npcap directly under end-user terms. **With OEM:** Purchase Nmap OEM & Npcap OEM Redistribution Licences for silent `/S` bundled installation. |
| **5. Not Suitable for Redistribution (User-Managed Only)** | Explicit anti-commercial-product / anti-redistribution terms | **Semgrep Official Rules (`semgrep-rules` v1.0)** | **Never bundle or host.** Use audited Apache-2.0/MIT/custom rules (or `Opengrep` open ruleset), or allow end-users to optionally point to locally fetched rules for internal use at their own discretion. |

---

## 6. OS Installation Plans & Windows-to-Linux Worker Strategy

### 6.1 Linux Edition Installation Plan (Target: Ubuntu 22.04/24.04 LTS, Debian 12, RHEL/Rocky 9 — x86_64)
- **Packaged Core (`.deb` / `.rpm` + `systemd` service):** Installs Python FastAPI backend, built React static assets, SQLite/artefact directories (`/var/lib/<app>/`), and isolated worker venvs (`/opt/<app>/venv/`).
- **Capabilities & Least Privilege:** Backend runs as dedicated unprivileged service user (`secplatform`); packet capture helper (`dumpcap`/capture wrapper or `zeek`) granted minimal Linux capabilities (`cap_net_raw,cap_net_admin=eip`) rather than full `root`.
- **Tool Provisioning:**
  - Bundled/pinned static binaries under `/opt/<app>/bin/`: `nuclei`, `gitleaks`, `trivy`, `binwalk` (if enabled), `syft` (if enabled).
  - Isolated Python venv: `semgrep` (or `opengrep`) + `checkov`.
  - Bundled/package-managed: `nmap` (via distro package or OEM), `zeek` (via Zeek OBS repo or local package), `OWASP ZAP` + `Temurin JRE 17/21`.
  - Containerised (Docker/Podman required only if Firmware module enabled): `EMBA` image pulled/loaded offline.

### 6.2 Windows Edition Installation Plan (Target: Windows 10/11, Windows Server 2019/2022 — x64)
- **Packaged Core (MSI / Inno Setup / WiX + Windows Service):** Installs FastAPI backend, React UI, SQLite/artefact directories (`C:\ProgramData\<app>\`), and Windows OS adapters.
- **Native Bundled Binaries:** `nuclei.exe`, `gitleaks.exe`, `trivy.exe`, isolated Python runtime (`checkov`, `semgrep` — signed or documented for Smart App Control/Defender exclusions), `OWASP ZAP` + private `Temurin JRE`.
- **Prerequisite Installation Wizard (Default Commercial-Safe Path):** On first launch / installer pre-flight check, detects whether `Npcap` and `Nmap` are installed and properly versioned; guides the administrator through customer installation (or silently invokes OEM installers *only* if OEM licences are active).
- **Capture Helper:** Uses `dumpcap` (or Npcap API capture helper) on authorised Windows interfaces to produce bounded `.pcapng`/`.pcap` files.

### 6.3 Windows-to-Linux Worker Strategy (Zeek & EMBA)
Because native Windows `Zeek` live capture is not production-ready and `EMBA` (plus full `Binwalk` filesystem extractors) requires Linux:

1. **Architecture — Remote/Local Linux Worker API (Recommended) + Graceful Degradation:**
   - **Capture vs. Analysis Split for Zeek:**
     1. On Windows, the platform captures authorised traffic natively using **Npcap** (via `dumpcap` / bounded ring-buffer PCAP files, strictly scoped by interface & BPF filter).
     2. Completed PCAP chunks are dispatched over local mTLS/authenticated HTTP to a **Controlled Linux Analysis Worker** (either a lightweight hardened Linux VM appliance on the Windows host/Hyper-V *or* a dedicated Linux node on the customer's LAN).
     3. The Linux worker runs `zeek -r <chunk>.pcap policy/tuning/json-logs.zeek` in an isolated sandbox and returns structured JSON logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`) to the Windows core engine.
   - **Why NOT rely on WSL2 or Docker Desktop for live capture:** WSL2 and Docker Desktop run behind virtualised NAT/Hyper-V switches and do not reliably expose physical NICs or SPAN/mirrored switch ports in promiscuous mode. (Even for offline PCAPs, Docker Desktop carries commercial licensing thresholds for larger SMBs/enterprises, whereas a dedicated Linux LAN worker or open-source Hyper-V/VirtualBox Linux appliance avoids Docker Desktop licensing issues.)
   - **Firmware Analysis on Windows:** Uploaded firmware is forwarded to the same Controlled Linux Analysis Worker (which runs `EMBA` in static-only container mode) and returns structured CSV/JSON findings.
   - **Graceful Degradation (Zero-Worker Mode):** If a Windows customer deploys **without** a Linux worker configured, the Windows edition remains fully functional for discovery/Nmap, Nuclei, Semgrep, Gitleaks, Trivy, Checkov, ZAP, host config/patch checks, and PCAP capture/recording—while clearly marking `Zeek Deep Protocol Analysis` and `EMBA Firmware Analysis` as *"Requires Linux Analysis Worker"* in the UI and reports (`SRS1.txt` §10 honesty requirement).

---

## 7. Proposed Scanner Integration Interfaces

Every external tool will sit behind a strict Python contract (`ScannerAdapter` ABC) inside the orchestration layer:

1. **Pre-Execution Scope & Permission Gate:** Validates target against registered `ScopeRule` (CIDR/host/URL/repo/firmware hash) and scan profile (`passive` vs `safe_active` vs `approved_intrusive`) *before* building CLI arguments.
2. **Command Builder (No Shell Interpolation):** Always uses `subprocess.Popen` / `asyncio.create_subprocess_exec` with `shell=False`, explicit argument lists, and validated paths (preventing command injection from filenames, URLs, or scanner outputs).
3. **Isolation & Resource Guardrails:**
   - Dedicated per-scan ephemeral workspace directory with size quotas.
   - Configurable wall-clock timeout, CPU/memory limits (cgroups/containers on Linux; Windows Job Objects on Windows), and non-privileged execution user.
   - Offline mode enforcement (`--skip-db-update`, `--offline`, no unintended outbound telemetry).
4. **Structured Output Ingestion & Streaming:**
   - Standardised parser per tool: XML (`Nmap`), JSONL (`Nuclei`, `Zeek`), JSON (`Gitleaks`, `Trivy`, `Checkov`, `Semgrep`, `ZAP`, `Binwalk`), CSV/JSON (`EMBA`).
   - Strict schema validation treating all scanner output as **untrusted input** (size caps, safe XML parsing via `defusedxml`, secret value redaction/SHA-256 fingerprinting *before* DB storage).
5. **Error & Coverage Telemetry:** Captures exit codes, stderr tail, partial results, and coverage limitations (`timed_out`, `unsupported_filesystem`, `missing_permission`) so one scanner failure never crashes the platform.

---

## 8. Resource Requirements (Realistic Small-Business Deployment)

| Deployment Tier | Target Profile | CPU | RAM | Disk (SSD) | Notes |
|---|---|---|---|---|---|
| **Tier 1: Standard SMB Node** (Linux or Windows, *without* EMBA) | Code, secrets, SCA/containers, IaC, network discovery, Nuclei, ZAP, host config/patch, bounded PCAP capture | **4 vCPU / cores** | **8 GB RAM** | **25 GB free** (app + offline Trivy DB + SQLite + logs/PCAP ring buffer) | Handles sequential/limited-concurrency (2–3 concurrent) scans comfortably. ZAP + Trivy DB are the largest memory consumers (~1.5–2.5 GB peak). |
| **Tier 2: Full IoT / Firmware-Capable Node** (Linux host or Linux Analysis Worker running EMBA static-only) | Everything in Tier 1 + **EMBA static firmware analysis** + continuous Zeek | **8+ cores** | **16 GB minimum** (24–32 GB recommended) | **60–100 GB free** | EMBA's unpacked firmware trees, parallel extraction scripts, and CVE DBs require >=16 GB RAM to avoid OOM kills. |

---

## 9. Frozen Phase 1 Baseline & Changeable Packaging Profiles

Phase 1 requirements are **frozen** on the following architecture-neutral decisions, with licensing/packaging toggles isolated to build-time configuration:

1. **Packaging Mode Toggle (`PACKAGING_PROFILE`):**
   - `wizard_default` (No OEM licences required): Customer installs `Nmap` & `Npcap` via guided setup wizard; `EMBA` pulled as external container; `Semgrep CE` paired only with audited permissive/custom rules (or `Opengrep` drop-in).
   - `oem_commercial` (OEM licences active): Silent bundled `Nmap`/`Npcap` OEM installers enabled; proprietary-safe `THIRD_PARTY_NOTICES.md` generated.
   - `open_distribution` (If platform itself is released under a GPLv3-compatible open licence): Enables direct bundling of copyleft components subject to licence notice generation.
2. **Tool Consolidation (Frozen):** `Trivy` is primary for CVEs/containers/rootfs/SBOMs (`Grype` excluded; `Syft` conditional on SBOM validation); `Gitleaks` is primary for secrets; `Checkov` is gated to non-container IaC manifests; `Nmap` (discovery/service ID) -> `Nuclei` (stateless checks) -> `OWASP ZAP` (stateful DAST) boundaries are enforced by the orchestrator.
3. **Windows-to-Linux Worker (Frozen):** `Zeek` (offline PCAP processing from Windows `Npcap` captures) and `EMBA` (static-only firmware analysis) execute on an optional local/LAN **Linux Analysis Worker**, with honest capability reporting and graceful degradation when unconfigured.
4. **Host Config & Patch Inspection (`FR-25`, `FR-37–42`, Frozen):** Implemented via thin OS-specific Python adapters (`LinuxAdapter` / `WindowsAdapter`) collecting installed packages, firewall rules, services, and config files, paired with `Trivy` package/CVE matching behind a pluggable collector interface.
