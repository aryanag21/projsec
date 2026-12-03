# Security and Isolation Design

**Document ID:** `SECURITY_DESIGN.md`  
**Phase:** Phase 2 — Architecture Design  
**Date:** 2026-11-26  
**References:** Master Instructions §8, [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md) §4

---

## 1. Threat Model & Core Security Boundaries

Because this platform executes offensive-capable scanners (`Nmap`, `Nuclei`, `ZAP`) and ingests untrusted third-party inputs (arbitrary repositories, firmware binaries, raw network packets, scanner outputs), the platform itself is a high-value attack surface.

Key trust boundaries:
1. **Dashboard User <-> Backend API** (Auth, RBAC, CSRF/XSS, zero shell exposure).
2. **Orchestrator <-> Target Networks/Apps** (Authorised scope enforcement, passive vs. active separation).
3. **Orchestrator <-> Untrusted Files & Scanners** (Sandboxing, path-traversal prevention, command-injection immunity).
4. **Windows Host <-> Linux Analysis Worker** (mTLS/token auth, bounded payloads, zero host-escape).

---

## 2. Scope Enforcement & Active/Passive Separation

1. **Mandatory Pre-Flight `ScopeGate`:**
   - Every active scan task (`Nmap`, `Nuclei`, `ZAP`) passes through `backend/app/scopes/` (`ScopeGate`) immediately before execution.
   - Network targets are parsed via Python `ipaddress` and validated as subsets of registered `ScopeRule(target_type='cidr'|'ip'|'hostname')` entries; private/loopback/link-local targets are **not** implicitly allowed unless registered.
   - URLs are normalised (scheme, host, port, path prefix, resolving DNS before scan to prevent DNS-rebinding/SSRF to internal non-scoped IPs).
   - Out-of-scope targets are rejected with HTTP `403` and logged to `audit_logs` (`outcome='denied'`).
2. **Three-Tier Scan Modes:**
   - `passive`: Packet capture (`libpcap`/`Npcap` + `Zeek`), static code/secret/SBOM/config/firmware analysis. Never sends active probe packets.
   - `safe_active` (Default for active scans): Discovery, service version detection, safe TLS/header/template checks, passive+safe DAST. Excludes DoS, brute-force, destructive payloads.
   - `intrusive_approved`: Only unlocked when the `ScopeRule` has `allow_intrusive=1` **and** an `admin` user explicitly confirms an approval prompt (recorded in `audit_logs`).

---

## 3. Process Isolation & Untrusted Input Handling (`NFR-11`)

### 3.1 Command Execution Safety
- **Zero `shell=True`:** All subprocess calls use `subprocess` / `asyncio.create_subprocess_exec` with `shell=False` and static argument lists.
- **No Scanner-Driven Control Flow:** Scanner outputs never generate dynamic shell commands, template paths, or target URLs outside registered scope.

### 3.2 Untrusted Firmware & Code Isolation
- **Linux Edition:**
  - `EMBA` runs inside an unprivileged container (`--network=none`, `--cap-drop=ALL`, `--read-only` root with bounded tmpfs/output mount, CPU & RAM cgroup caps).
  - `Semgrep`/`Trivy`/`Binwalk` execute under a dedicated low-privilege service/worker account on a read-only/isolated copy of the target directory, with `RLIMIT_AS`, `RLIMIT_FSIZE`, and wall-clock timeouts.
  - Firmware extraction enforces Zip-slip / symlink-escape checks (`Path.resolve().is_relative_to(extract_root)`), max extracted size quotas, and max file-count limits to defeat decompression bombs.
- **Windows Edition:**
  - Subprocesses execute inside **Windows Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, memory/CPU/process-count caps) with restricted tokens where applicable, plus strict Zip-slip/symlink traversal guards before inspecting any extracted files.
  - Deep firmware extraction (`EMBA`) runs in the isolated Linux Analysis Worker container (`--network=none`).

### 3.3 Untrusted Scanner Output Parsing
- XML (`Nmap`) parsed strictly via `defusedxml` (blocking XXE and billion-laughs DoS).
- JSON/JSONL/CSV streams enforce maximum file size and record-count caps before deserialisation.

---

## 4. Authentication, RBAC, Secrets & Network Exposure

- **Local Auth:** Passwords hashed with **Argon2id**; short-lived signed JWTs (`HS256` with CSPRNG key generated at install time and stored with `0600` / Windows ACLs restricted to service account) or `HttpOnly` secure cookies.
- **Account Lockout & Audit:** Configurable failed-login rate limiting; all logins, user/role edits, scope edits, scan launches, and status changes logged in `audit_logs`.
- **RBAC Matrix:**
  - `admin`: Full access (environments, scopes, users, intrusive scan approvals, worker/DB settings, scans, findings, reports).
  - `standard`: Read dashboards/assets/findings/reports; run `passive` and `safe_active` scans within existing scopes; update finding triage notes/`under review` (configurable restriction on `accepted risk` / scope creation).
- **Dashboard TLS & Binding:** Defaults to `127.0.0.1:8443` over local HTTPS. Optional LAN binding requires explicit administrator enablement and enforces TLS 1.2+.
- **Secret Protection (`NFR-13`, `NFR-30`):** Detected secrets are masked + SHA-256 salted-hashed before persistence; platform credentials (e.g., ZAP API auth headers or Linux worker tokens) are encrypted at rest using OS-protected keys (DPAPI / Windows service ACLs on Windows; `0600` keyfile / keyring on Linux).

---

## 5. AI Safety Guardrails (Prompt §3.4 & §8)

- **Disabled by default.** No external/cloud LLM API calls exist in core workflows.
- If a user optionally connects a local LLM runtime (e.g., local loopback inference endpoint) for finding explanation or report summarisation:
  - It receives only sanitised, masked finding summaries (never raw secrets, raw PCAPs, or full proprietary source files).
  - It has **zero tool/shell/filesystem/network-execution privileges** and cannot modify finding statuses, severities, scopes, or system configurations.
