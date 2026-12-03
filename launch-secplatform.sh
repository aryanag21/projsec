#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

HOST="${SECPLATFORM_HOST:-127.0.0.1}"
PORT="${SECPLATFORM_PORT:-8443}"
export SECPLATFORM_DATA_DIR="${SECPLATFORM_DATA_DIR:-$ROOT/data}"
export SECPLATFORM_HOME="$ROOT"

NO_BROWSER=0
if [ "${1:-}" = "--no-browser" ]; then
  NO_BROWSER=1
fi

VENV_PY="$ROOT/.venv/bin/python"

if [ ! -x "$VENV_PY" ]; then
  if command -v python3 >/dev/null 2>&1; then
    echo "[SecPlatform Local] Creating local virtual environment..."
    python3 -m venv "$ROOT/.venv"
  else
    echo "[SecPlatform Local] Error: python3 (3.11+) not found on PATH." >&2
    exit 1
  fi
fi

if ! "$VENV_PY" -c "import fastapi, uvicorn, alembic, app.main" >/dev/null 2>&1; then
  echo "[SecPlatform Local] Installing runtime packages into .venv..."
  if [ -d "$ROOT/.wheels" ]; then
    "$VENV_PY" -m pip install --no-index --find-links "$ROOT/.wheels" \
      -e "$ROOT/shared" -e "$ROOT/scanners" -e "$ROOT/collectors" -e "$ROOT/worker" -e "$ROOT/backend"
  else
    "$VENV_PY" -m pip install --upgrade pip
    "$VENV_PY" -m pip install \
      -e "$ROOT/shared" -e "$ROOT/scanners" -e "$ROOT/collectors" -e "$ROOT/worker" -e "$ROOT/backend"
  fi
fi

if [ ! -f "$ROOT/frontend/dist/index.html" ]; then
  if ! command -v npm >/dev/null 2>&1; then
    echo "[SecPlatform Local] Error: frontend/dist is missing and npm is not installed." >&2
    exit 1
  fi
  echo "[SecPlatform Local] Building frontend dashboard bundle..."
  (
    cd "$ROOT/frontend"
    if [ ! -d "node_modules" ]; then
      npm ci || npm install
    fi
    npm run build
  )
fi

if [ "$NO_BROWSER" -eq 0 ] && [ -z "${CI:-}" ]; then
  URL="http://$HOST:$PORT/"
  (
    for _ in $(seq 1 40); do
      if "$VENV_PY" -c "import httpx, sys; r = httpx.get('http://$HOST:$PORT/api/v1/health/ready', timeout=1.0); sys.exit(0 if r.status_code == 200 else 1)" >/dev/null 2>&1; then
        if command -v xdg-open >/dev/null 2>&1; then
          xdg-open "$URL" >/dev/null 2>&1 || true
        elif command -v open >/dev/null 2>&1; then
          open "$URL" >/dev/null 2>&1 || true
        fi
        exit 0
      fi
      sleep 0.3
    done
  ) &
fi

echo "[SecPlatform Local] Starting at http://$HOST:$PORT/ (data: $SECPLATFORM_DATA_DIR)"
exec "$VENV_PY" -m uvicorn app.main:app --host "$HOST" --port "$PORT"
