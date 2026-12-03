; Inno Setup 6 Installer Script for Local-First Security Auditing Platform (Windows)
; Supports changeable PACKAGING_PROFILE via /DPACKAGING_PROFILE=wizard_default|oem_commercial

#ifndef PACKAGING_PROFILE
  #define PACKAGING_PROFILE "wizard_default"
#endif

#ifndef SAST_PROFILE
  #define SAST_PROFILE "semgrep_open_rules"
#endif

#define AppName "Local-First Security Auditing Platform"
#define AppVersion "1.0.0"
#define AppPublisher "Local-First Security Platform Project"

[Setup]
AppId={{8F9C318E-5432-4B7A-9F22-5581C1C01D01}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\SecPlatformLocal
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputBaseFilename=SecPlatform-Windows-Setup-{#PACKAGING_PROFILE}-v{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\..\THIRD_PARTY_NOTICES.md

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut to open the local Security Dashboard"; GroupDescription: "Additional tasks:"

[Files]
Source: "..\..\backend\*"; DestDir: "{app}\backend"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__,*.pyc,.pytest_cache,.mypy_cache,.ruff_cache"
Source: "..\..\shared\*"; DestDir: "{app}\shared"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__,*.pyc"
Source: "..\..\scanners\*"; DestDir: "{app}\scanners"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__,*.pyc"
Source: "..\..\collectors\*"; DestDir: "{app}\collectors"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__,*.pyc"
Source: "..\..\worker\*"; DestDir: "{app}\worker"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "__pycache__,*.pyc"
Source: "..\..\frontend\dist\*"; DestDir: "{app}\frontend\dist"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\packaging\windows\service_host.py"; DestDir: "{app}\packaging\windows"; Flags: ignoreversion
Source: "..\..\scripts\setup_windows.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\.env.example"; DestDir: "{app}"; Flags: ignoreversion

; Under OEM Commercial packaging only, an administrator builds with vendor OEM bundles placed in packaging/windows/oem_payloads/
#if PACKAGING_PROFILE == "oem_commercial"
Source: "oem_payloads\*"; DestDir: "{app}\tools\oem"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
#endif

[Dirs]
Name: "{commonappdata}\SecPlatformLocal\data"
Name: "{commonappdata}\SecPlatformLocal\logs"
Name: "{commonappdata}\SecPlatformLocal\artefacts"
Name: "{commonappdata}\SecPlatformLocal\intel"

[Icons]
Name: "{group}\SecPlatform Local Dashboard"; Filename: "http://127.0.0.1:8443/"
Name: "{group}\Start SecPlatform Service"; Filename: "{app}\.venv\Scripts\python.exe"; Parameters: """{app}\packaging\windows\service_host.py"" --host 127.0.0.1 --port 8443 --data-dir ""{commonappdata}\SecPlatformLocal\data"""; WorkingDir: "{app}"
Name: "{autodesktop}\SecPlatform Local"; Filename: "http://127.0.0.1:8443/"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SOFTWARE\SecPlatformLocal"; ValueType: string; ValueName: "PackagingProfile"; ValueData: "{#PACKAGING_PROFILE}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\SecPlatformLocal"; ValueType: string; ValueName: "SastProfile"; ValueData: "{#SAST_PROFILE}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\SecPlatformLocal"; ValueType: string; ValueName: "DataDir"; ValueData: "{commonappdata}\SecPlatformLocal\data"; Flags: uninsdeletekey

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Set-Location '{app}'; if (-not (Test-Path '.venv')) {{ python -m venv .venv }}; .\.venv\Scripts\python.exe -m pip install -e .\shared -e .\scanners -e .\collectors -e .\worker -e .\backend; $env:SECPLATFORM_DATA_DIR='{commonappdata}\SecPlatformLocal\data'; Push-Location backend; try {{ ..\.venv\Scripts\alembic.exe upgrade head }} finally {{ Pop-Location }}"""; StatusMsg: "Setting up Python runtime and SQLite WAL database..."; Flags: runhidden waituntilterminated
#if PACKAGING_PROFILE == "wizard_default"
Filename: "http://127.0.0.1:8443/"; Description: "Open Local Dashboard & Prerequisite Wizard (Nmap/Npcap setup)"; Flags: shellexec postinstall skipifsilent
#endif
