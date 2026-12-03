# Linux Installation & Deployment Guide

## 1. Supported Environments & Architecture

The Linux edition runs the exact same FastAPI core, SQLite WAL engine, UnifiedFinding normaliser, cross-layer correlator, risk scoring engine, and React dashboard while adding native `LinuxCollector` inspection (`/etc/os-release`, `systemctl`, `ufw`/`nftables`, dpkg/rpm inventories) and direct execution of `Zeek` and `EMBA`.

## 2. Bootstrap From Source

```bash
chmod +x scripts/setup_linux.sh
./scripts/setup_linux.sh
```

Build the React frontend bundle:

```bash
(cd frontend && npm ci && npm run build)
```

Start locally bound to loopback:

```bash
export SECPLATFORM_OS_FAMILY=linux
export SECPLATFORM_DATA_DIR=/var/lib/secplatform/data
.venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8443
```

## 3. Systemd Production Services

Hardened systemd unit templates are provided in [secplatform.service](file:///c:/Users/aryan/projects/projsec/packaging/linux/systemd/secplatform.service) and [secplatform-worker.service](file:///c:/Users/aryan/projects/projsec/packaging/linux/systemd/secplatform-worker.service):

- Main API & dashboard unit runs as unprivileged `secplatform` user (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/secplatform`).
- Isolated Analysis Worker unit runs as `secplatform-worker` on `127.0.0.1:8744`, requires `SECPLATFORM_WORKER_TOKEN` (>= 16 chars) in `/etc/secplatform/worker.env` (`chmod 0600`), and confines untrusted firmware extraction and bounded PCAP analysis.

## 4. Packaging Scripts

- Debian / Ubuntu `.deb`: [build_deb.sh](file:///c:/Users/aryan/projects/projsec/packaging/linux/build_deb.sh)
- RHEL / Rocky / Fedora `.rpm`: [build_rpm.sh](file:///c:/Users/aryan/projects/projsec/packaging/linux/build_rpm.sh)

Both scripts respect `PACKAGING_PROFILE` (`wizard_default`, `open_distribution`, `oem_commercial`) and `SAST_PROFILE` (`semgrep_open_rules`, `opengrep_open_rules`, `semgrep_user_local_rules`).
