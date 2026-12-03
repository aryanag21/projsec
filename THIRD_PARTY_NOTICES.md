# Third-Party Notices and Licence Inventory

This inventory tracks platform runtime dependencies and external scanner integrations. External scanner packaging/licensing posture is controlled via `PACKAGING_PROFILE` and `SAST_PROFILE` (see `docs/DEPENDENCY_SPECIFICATION.md`).

## 1. Platform Core Runtime Dependencies (Phase 2)

| Component | Licence | Usage |
|---|---|---|
| FastAPI / Starlette | MIT / BSD-3-Clause | Backend HTTP API framework |
| Uvicorn | BSD-3-Clause | Local ASGI server |
| Pydantic / pydantic-settings | MIT | Schema validation & typed configuration |
| SQLAlchemy | MIT | ORM & SQLite WAL engine layer |
| Alembic | MIT | Database schema migrations |
| NetworkX | BSD-3-Clause | In-memory asset & finding relationship graph |
| defusedxml | PSFL | XXE-safe XML parsing for Nmap outputs |
| argon2-cffi | MIT | Local Argon2id password hashing |
| PyJWT | MIT | Local session JWT signing & verification |
| ReportLab | BSD | Offline PDF assessment report generation |
| python-multipart | Apache-2.0 | Local firmware and offline bundle uploads |
| psutil | BSD-3-Clause | Cross-platform process, interface, and resource telemetry |
| httpx | BSD-3-Clause | Local worker IPC and test HTTP client |
| React / React-DOM / TypeScript / Vite | MIT / Apache-2.0 | Local web dashboard UI |

## 2. External Scanner Integration Classifications

> External scanners are **never** statically linked into our proprietary Python core; they are invoked as isolated external subprocesses or separate workers per `docs/SCANNER_INTEGRATION_SPEC.md`.

1. **Permissive & Bundling-Safe:** `Nuclei` (MIT), `Gitleaks` (MIT), `Binwalk v3` (MIT), `Zeek` (BSD-3-Clause), `Trivy` (Apache-2.0), `Syft` (Apache-2.0, conditional), `Checkov` (Apache-2.0), `OWASP ZAP` (Apache-2.0).
2. **Permissive with Attribution / Classpath Exception:** `Eclipse Temurin JRE 17/21 LTS` (GPLv2 + Classpath Exception).
3. **Copyleft / Source-Disclosure Implications (Subprocess/Container Isolation & Legal Review):** `Semgrep CE` (LGPL-2.1), `EMBA` (GPL-3.0).
4. **Proprietary or OEM Licensing Required for Bundling:** `Nmap` (NPSL), `Npcap` (Proprietary EULA) — handled via customer Guided Prerequisite Wizard in `PACKAGING_PROFILE=wizard_default` or OEM builds in `oem_commercial`.
5. **Not Suitable for Redistribution (Never Bundled):** Official `semgrep-rules` (Semgrep Rules License v1.0) — replaced with audited permissive/custom rules or `Opengrep` open ruleset (`SAST_PROFILE`).
