# Unified Windows verification runner: lint, typecheck, migrations, tests, and build
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvRuff = Join-Path $RepoRoot ".venv\Scripts\ruff.exe"
$VenvMypy = Join-Path $RepoRoot ".venv\Scripts\mypy.exe"
$VenvPytest = Join-Path $RepoRoot ".venv\Scripts\pytest.exe"

Write-Host "=== Backend Lint (ruff) ==="
Push-Location (Join-Path $RepoRoot "backend")
try {
    & $VenvRuff check app migrations tests ..\shared ..\scanners ..\collectors ..\worker ..\packaging\windows\service_host.py ..\packaging\build_portable_bundle.py ..\scripts\build_intel_bundle.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "=== Backend Typecheck (mypy) ==="
    & $VenvMypy app ..\shared ..\scanners ..\collectors ..\worker ..\packaging\windows\service_host.py ..\packaging\build_portable_bundle.py ..\scripts\build_intel_bundle.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "=== Backend Tests (pytest) ==="
    & $VenvPytest -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "=== Frontend Lint, Test & Build ==="
Push-Location (Join-Path $RepoRoot "frontend")
try {
    npm run lint
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "All Windows checks passed."
