# Testing and Validation Plan

**Document ID:** `TESTING_PLAN.md`  
**Phase:** Phase 1 / Phase 8 — Verification & Validation Plan  
**Date:** 2026-11-26  
**References:** [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), [SECURITY_DESIGN.md](file:///c:/Users/aryan/projects/projsec/docs/SECURITY_DESIGN.md), [IMPLEMENTATION_ROADMAP.md](file:///c:/Users/aryan/projects/projsec/docs/IMPLEMENTATION_ROADMAP.md)

---

## 1. Test Environments & Controlled Vulnerable Targets

All active security testing is executed exclusively inside isolated, authorised lab networks/containers:
- **Linux Test VMs:** Clean Ubuntu 24.04 LTS, Debian 12, RHEL/Rocky 9 (`x86_64`).
- **Windows Test VMs:** Clean Windows 11 & Windows Server 2022 (`x64`), both standalone and paired with a LAN Linux Analysis Worker VM.
- **Authorised Vulnerable Test Fixtures:**
  - *Code & Secrets:* Synthetic repo containing intentional SQLi/XSS, dummy `AKIA...` test tokens, vulnerable `package-lock.json`/`requirements.txt`, and Terraform/K8s misconfigurations.
  - *Web/API:* Local containerised OWASP Juice Shop / crAPI instance bound strictly to an authorised lab subnet.
  - *Network & Traffic:* Local lab subnet with intentional open test services (self-signed/TLS 1.0 test endpoint, cleartext HTTP Basic Auth / FTP fixture PCAPs).
  - *Firmware:* Intentionally vulnerable open-source IoT test firmware images (e.g., Damn Vulnerable Router Firmware / synthetic SquashFS test image) plus malformed/zip-slip adversarial binaries.

---

## 2. Verification Matrix (Phase 8 Release Validation + Per-Slice CI)

Tests live in `backend/tests/` (core API/pipeline), `scanners/<tool>/tests/` (per-adapter parser & fixture suites), and `tests/` (cross-component E2E, security boundary, offline & OS-parity suites):

| Test Category | What Is Verified | Pass Criteria |
|---|---|---|
| **1. Core Unit Tests (`backend/tests/`)** | `ScopeGate` (CIDR, DNS/SSRF, paths), `UnifiedFinding` validation, 6-state lifecycle FSM, secret masking/SHA-256 hashing, `dedup_fingerprint`, `risk` scorer formula, `NetworkX` graph queries | 100% deterministic pass; zero plaintext secret leakage in DB/logs/JSON. |
| **2. Database & Concurrency** | SQLite WAL migrations (`backend/migrations/`), foreign keys, `DatabaseWriter` under 50 concurrent write tasks, online `sqlite3.backup()` & restore | Zero `SQLITE_BUSY` failures; restored DB matches pre-backup checksums/counts. |
| **3. Scanner Integrations (`scanners/*/`)** | Each vertical slice (`gitleaks`, `nmap`, `trivy`, `semgrep`, `nuclei`, `zap`, `checkov`, `zeek`, `firmware`) with golden fixture outputs + live lab target execution | Valid `UnifiedFinding` emission; no duplicate CVE/secret floods when multiple scanners run on the same target. |
| **4. Linux-Specific Tests (`collectors/linux/`)** | Linux collector (`procfs`, `nftables`/`iptables`, `dpkg`/`rpm` package audit), `libpcap` live capture with `cap_net_raw` (non-root), `EMBA` `--network=none` container isolation, `systemd` service lifecycle | Service runs as non-root `secplatform`; captures packets without full root; EMBA isolated from host network. |
| **5. Windows-Specific Tests (`collectors/windows/`, `worker/`)** | Windows collector (WMI/Registry, Windows Firewall, HotFix/installed software), `Npcap`/`dumpcap` capture -> `worker/communication` -> `Zeek` & `EMBA`, Windows Service lifecycle, Prerequisite Wizard detection, graceful degradation without worker | Zero crashes when Linux worker absent; clear coverage disclosure; Npcap/Nmap wizard detects missing/present installs accurately. |
| **6. Scope Enforcement (`AC-22`)** | Attempting `Nmap`, `Nuclei`, `ZAP`, or `Gitleaks` scans against unregistered IPs, out-of-scope CIDRs, redirects to `127.0.0.1`/metadata IPs, or `intrusive` scans by `standard` users | Blocked at `ScopeGate` with `403`, zero packets/requests sent, `denied` event recorded in `audit_logs`. |
| **7. Failure & Adversarial Input Handling (`AC-21`)** | Crashing scanner exit code (`!= 0`), hung scanner exceeding timeout, truncated/malformed XML/JSON, XXE payload in Nmap XML, Zip-slip (`../../etc/passwd`) and symlink-escape inside firmware archive, decompression bomb | Platform stays responsive; failed task recorded with partial results preserved; adversarial archives rejected safely inside sandbox. |
| **8. Normalisation, Dedup, Correlation & Risk** | Overlapping findings across `Trivy` + `Nmap`/`Nuclei`, `Gitleaks` + `Zeek` cleartext token, `Semgrep` + `ZAP` SQLi, `EMBA` + `Nmap` IoT service; remediation fix verification (`resolved` -> regression reopen) | Exact correlation groups created; explainable `risk_explanation` matches formula; resolved issue reopens cleanly on regression. |
| **9. Resource Usage & Performance (`NFR-01/05`)** | Overview API latency under active background scan; memory/CPU ceilings on Tier 1 (8 GB) and Tier 2 (16 GB + EMBA) hosts | Overview loads `< 5s`; scanner CPU/RAM limits prevent host OOM or UI lockup. |
| **10. Local-Only / Air-Gapped Operation (`AC-20`)** | Full scan suite executed inside a firewall-blocked offline VM (`iptables DROP` / disconnected NIC) after offline intelligence bundle import | Core scans, correlation, risk scoring, dashboard, and PDF export complete with **zero outbound internet calls**. |
| **11. Install / Upgrade / Uninstall (`AC-01/02`)** | Clean install, service start, scan execution, data-preserving upgrade, and clean uninstall on Ubuntu/Debian/RHEL and Windows 10/11/Server 2022 | Clean exit codes; service registers/starts reliably; uninstall removes binaries cleanly with documented data-retention choice. |
