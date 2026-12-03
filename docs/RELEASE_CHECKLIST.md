# v1.0 Release Readiness Checklist

## Functional Completeness (8-Phase Roadmap)

- [x] Phase 1: Frozen requirements, architecture, DB schema, finding schema, scanner specs, and changeable licence profiles (`PACKAGING_PROFILE`, `SAST_PROFILE`).
- [x] Phase 2: Repository structure, Alembic SQLite WAL migrations (17 tables), logging redaction, typed configuration, Windows/Linux bootstrap & CI pipeline.
- [x] Phase 3: Local Argon2id auth + RBAC + audit logs, Environment & ScopeGate controls, Asset inventory + NetworkX graph, ScanOrchestrator + UnifiedFinding + 6-state lifecycle + explainable RiskScoringEngine.
- [x] Phase 4: All 9 scanner adapters implemented & verified (`Gitleaks`, `Nmap`, `Trivy` + conditional `Syft`, `Semgrep/Opengrep`, `Nuclei`, `OWASP ZAP`, `Checkov`, `Zeek`, `Binwalk / EMBA`).
- [x] Phase 5: Cross-layer correlation engine, prioritised asset ranking, and automated targeted fix-verification rescans.
- [x] Phase 6: PDF (ReportLab) & JSON assessment reports, firmware upload endpoint, dependency inventory API, disabled-by-default AI guard, and complete 15-screen React + TypeScript dashboard SPA served cleanly from FastAPI.
- [x] Phase 7: Native `WindowsCollector` & `LinuxCollector`, Controlled Linux Analysis Worker (`worker/`), Prerequisite Wizard API, offline intelligence `.tar.gz` importer with SHA-256 verification, and Inno Setup / `.deb` / `.rpm` / systemd packaging files.
- [x] Phase 8: End-to-end realistic multi-layer SMB/IoT test scenarios, Windows verification runner (`.\scripts\run_tests.ps1`), installation, user, admin, and known-limitations documentation.

## Security & Licence Gates Prior to Shipping

- [ ] Verify third-party commercial / OEM licences if building with `PACKAGING_PROFILE=oem_commercial` (Nmap NPSL / Npcap EULA / vendor scanner binaries).
- [ ] Run `scripts\build_intel_bundle.py` with fresh audited open-source feeds (`Trivy` DB, `Nuclei` MIT templates, open/custom SAST rules — never proprietary `semgrep-rules`).
- [ ] Confirm `SECPLATFORM_ENVIRONMENT=prod`, `SECPLATFORM_AI_ENABLED=false` (unless explicitly opted in), and `SECPLATFORM_HOST=127.0.0.1` for local appliance deployments.
- [ ] Execute `.\scripts\run_tests.ps1` cleanly on Windows release candidate commit and archive SHA-256 checksums of installer artefacts.
