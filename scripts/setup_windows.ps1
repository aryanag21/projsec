# Windows-first developer environment bootstrap script (Phase 2)
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "[1/5] Checking Python and Node toolchains..."
python --version
node --version
npm --version

if (-not (Test-Path ".venv")) {
    Write-Host "[2/5] Creating Python virtual environment in .venv..."
    python -m venv .venv
} else {
    Write-Host "[2/5] Using existing .venv..."
}

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$VenvAlembic = Join-Path $RepoRoot ".venv\Scripts\alembic.exe"

Write-Host "[3/5] Installing shared, scanners, collectors, worker, and backend dependencies..."
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -e .\shared -e .\scanners -e .\collectors -e .\worker -e ".\backend[dev]"

Write-Host "[4/5] Running SQLite WAL database migrations..."
Push-Location (Join-Path $RepoRoot "backend")
try {
    & $VenvAlembic upgrade head
} finally {
    Pop-Location
}

Write-Host "[5/5] Installing minimal frontend dependencies..."
Push-Location (Join-Path $RepoRoot "frontend")
try {
    npm install
} finally {
    Pop-Location
}

Write-Host "Setup complete. Run .\scripts\run_tests.ps1 to execute all checks."
