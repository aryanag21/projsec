# Local-First Security Auditing and Assessment Platform

A cross-platform (Windows & Linux), locally deployed security auditing platform built as modular vertical slices: execution and finding pipeline first, individual scanner adapters next, correlation & risk intelligence third, and the React/TypeScript dashboard on top of verified APIs.

## Repository Structure

```text
.
├── backend/            # FastAPI core API, SQLite WAL persistence, orchestration & analysis
│   ├── app/            # api, core, auth, assets, scopes, scans, findings, correlation, risk, workers, reports
│   ├── migrations/     # Alembic database schema migrations
│   └── tests/          # Backend unit & API slice tests
├── frontend/           # React + TypeScript + Vite 15-screen local security dashboard (served at / in built mode)
├── scanners/           # Standardised external tool adapters (base + 9 vertical slices)
├── collectors/         # OS-specific adapters (common, linux, windows)
├── worker/             # Controlled Linux Analysis Worker (Zeek PCAP & EMBA/Binwalk static firmware)
├── shared/             # Canonical schemas (enums, contracts) shared across backend/scanners/worker
├── packaging/          # Windows Inno Setup / service host & Linux systemd / .deb / .rpm builders
├── docs/               # Specifications, installation, operator/admin guides & release readiness checklist
├── scripts/            # Windows/Linux bootstrap, unified verification runner, and offline intel bundler
```

## Git Branching Strategy

- `main`: Protected stable baseline; every merge must pass full Windows & Linux CI checks.
- `phase/<phase>-<slug>`: Integration branch per roadmap phase (e.g., `phase/2-repo-setup`, `phase/3-core-pipeline`).
- `slice/<name>`: Short-lived vertical-slice branch (e.g., `slice/3.1-auth-rbac`, `slice/4.1-gitleaks`) merged back once unit + integration tests pass.

## Quickstart (Windows Priority)

Run from the repository root in PowerShell:

```powershell
.\scripts\setup_windows.ps1
.\scripts\run_tests.ps1
.\.venv\Scripts\python.exe packaging\windows\service_host.py --host 127.0.0.1 --port 8443 --data-dir .\data
```

Open `http://127.0.0.1:8443/` to bootstrap the initial local administrator account and inspect prerequisites.

Linux setup equivalent:

```bash
chmod +x scripts/setup_linux.sh
./scripts/setup_linux.sh
```

## Documentation Index

- Architecture & Specs: [PROJECT_OVERVIEW.md](file:///c:/Users/aryan/projects/projsec/docs/PROJECT_OVERVIEW.md), [SRS.md](file:///c:/Users/aryan/projects/projsec/docs/SRS.md), [ARCHITECTURE.md](file:///c:/Users/aryan/projects/projsec/docs/ARCHITECTURE.md), [SECURITY_DESIGN.md](file:///c:/Users/aryan/projects/projsec/docs/SECURITY_DESIGN.md)
- Operations & Release Guides: [INSTALL_WINDOWS.md](file:///c:/Users/aryan/projects/projsec/docs/INSTALL_WINDOWS.md), [INSTALL_LINUX.md](file:///c:/Users/aryan/projects/projsec/docs/INSTALL_LINUX.md), [USER_GUIDE.md](file:///c:/Users/aryan/projects/projsec/docs/USER_GUIDE.md), [ADMIN_GUIDE.md](file:///c:/Users/aryan/projects/projsec/docs/ADMIN_GUIDE.md), [KNOWN_LIMITATIONS.md](file:///c:/Users/aryan/projects/projsec/docs/KNOWN_LIMITATIONS.md), [RELEASE_CHECKLIST.md](file:///c:/Users/aryan/projects/projsec/docs/RELEASE_CHECKLIST.md)
