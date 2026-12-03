# Windows Installation & Deployment Guide

> **Edition Priority:** Primary verified platform (Windows 10 / 11 / Windows Server 2019+).

## 1. System Requirements

- Python `3.12+`
- Node.js `20+` and npm (required only when building frontend assets from source)
- Git `2.40+`
- Local administrator privileges when installing Npcap/Nmap or registering the Windows service
- RAM: 8 GiB minimum (16 GiB recommended when pairing with a Controlled Linux Analysis Worker running EMBA)

## 2. Option A — Developer / Local Service Setup

Run from the repository root in PowerShell:

```powershell
.\scripts\setup_windows.ps1
.\scripts\run_tests.ps1
```

Build the production React dashboard (already executed by `run_tests.ps1`):

```powershell
Push-Location frontend
npm ci
npm run build
Pop-Location
```

Start the local service strictly bound to loopback (`127.0.0.1:8443`):

```powershell
.\.venv\Scripts\python.exe packaging\windows\service_host.py --host 127.0.0.1 --port 8443 --data-dir .\data
```

Open `http://127.0.0.1:8443/` in a local browser. On first boot, create the initial local administrator account (minimum 12-character password).

## 3. Option B — Windows Installer Packaging (Inno Setup 6)

The installer script is located at [installer.iss](file:///c:/Users/aryan/projects/projsec/packaging/windows/installer.iss):

- **Default Distribution (`wizard_default`):** Does **not** bundle proprietary `Npcap` or `NPSL Nmap`. After installation, the local dashboard's **Settings & Prerequisites** screen inspects Windows prerequisites (`WinPcap/Npcap` service checks, `nmap.exe`, Java 17+ for OWASP ZAP) and guides customer installation.
- **Commercial OEM Build (`oem_commercial`):** Build with `/DPACKAGING_PROFILE=oem_commercial` after placing vendor-licensed binaries inside `packaging/windows/oem_payloads/`.

## 4. Optional Windows-to-Linux Analysis Worker Bridge

Deep firmware analysis (`EMBA`) and packet protocol inspection (`Zeek`) run natively on Linux. On Windows:

1. Deploy `worker/communication/server.py` on a local Linux VM/host or WSL2 instance bound to loopback or an isolated local management link.
2. Set `SECPLATFORM_LINUX_WORKER_URL=http://127.0.0.1:8744` in `.env` or environment variables.
3. Without a Linux Worker, Windows still supports Binwalk static fallback, read-only Windows host collection (OS/registry/Win32_Product/netsh firewall via `WindowsCollector`), bounded PCAP archiving, and all Windows-native scanners.

## 5. Offline Intelligence Import (Air-Gapped Networks)

Package approved vulnerability databases / Nuclei templates / open SAST rules on a connected staging host using [build_intel_bundle.py](file:///c:/Users/aryan/projects/projsec/scripts/build_intel_bundle.py):

```powershell
python scripts\build_intel_bundle.py --source .\intel_staging --output .\intel-bundle.tar.gz
```

Upload `.tar.gz` under **Settings & Prerequisites -> Offline Intelligence Bundle**. All archive members are validated against `manifest.sha256` and path-traversal/symlink checks before extraction into `data\intel`.
