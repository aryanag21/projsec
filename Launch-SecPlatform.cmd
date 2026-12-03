@echo off
setlocal enabledelayedexpansion

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

if "%SECPLATFORM_HOST%"=="" set "SECPLATFORM_HOST=127.0.0.1"
if "%SECPLATFORM_PORT%"=="" set "SECPLATFORM_PORT=8443"
if "%SECPLATFORM_DATA_DIR%"=="" set "SECPLATFORM_DATA_DIR=%ROOT%\data"
set "SECPLATFORM_HOME=%ROOT%"

set "OPEN_BROWSER_ARG=--open-browser"
if /I "%~1"=="--no-browser" set "OPEN_BROWSER_ARG="

set "VENV_PY=%ROOT%\.venv\Scripts\python.exe"

if not exist "%VENV_PY%" (
    where python >nul 2>nul
    if errorlevel 1 (
        where py >nul 2>nul
        if errorlevel 1 (
            echo [SecPlatform Local] Error: Python 3.11+ was not found on PATH.
            echo Install Python 3.11+ or run via Docker: docker compose up
            exit /b 1
        )
        echo [SecPlatform Local] Creating local virtual environment using py -3...
        py -3 -m venv "%ROOT%\.venv" || exit /b 1
    ) else (
        echo [SecPlatform Local] Creating local virtual environment using python...
        python -m venv "%ROOT%\.venv" || exit /b 1
    )
)

"%VENV_PY%" -c "import fastapi, uvicorn, alembic, app.main" >nul 2>nul
if errorlevel 1 (
    echo [SecPlatform Local] Installing runtime packages into .venv...
    if exist "%ROOT%\.wheels" (
        "%VENV_PY%" -m pip install --no-index --find-links "%ROOT%\.wheels" -e "%ROOT%\shared" -e "%ROOT%\scanners" -e "%ROOT%\collectors" -e "%ROOT%\worker" -e "%ROOT%\backend" || exit /b 1
    ) else (
        "%VENV_PY%" -m pip install --upgrade pip || exit /b 1
        "%VENV_PY%" -m pip install -e "%ROOT%\shared" -e "%ROOT%\scanners" -e "%ROOT%\collectors" -e "%ROOT%\worker" -e "%ROOT%\backend" || exit /b 1
    )
)

if not exist "%ROOT%\frontend\dist\index.html" (
    where npm >nul 2>nul
    if errorlevel 1 (
        echo [SecPlatform Local] Error: frontend\dist is missing and npm is not installed.
        exit /b 1
    )
    echo [SecPlatform Local] Building frontend dashboard bundle...
    pushd "%ROOT%\frontend"
    if not exist "node_modules" (
        call npm ci || call npm install || (popd & exit /b 1)
    )
    call npm run build || (popd & exit /b 1)
    popd
)

echo [SecPlatform Local] Starting at http://%SECPLATFORM_HOST%:%SECPLATFORM_PORT%/ (data: %SECPLATFORM_DATA_DIR%)
"%VENV_PY%" "%ROOT%\packaging\windows\service_host.py" --host "%SECPLATFORM_HOST%" --port "%SECPLATFORM_PORT%" --data-dir "%SECPLATFORM_DATA_DIR%" %OPEN_BROWSER_ARG%
exit /b %ERRORLEVEL%
