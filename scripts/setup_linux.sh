#!/usr/bin/env bash
# Linux developer environment bootstrap script (Phase 2)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/5] Checking Python and Node toolchains..."
python3 --version
node --version
npm --version

if [ ! -d ".venv" ]; then
  echo "[2/5] Creating Python virtual environment in .venv..."
  python3 -m venv .venv
fi

echo "[3/5] Installing shared, scanners, collectors, worker, and backend dependencies..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ./shared -e ./scanners -e ./collectors -e ./worker -e "./backend[dev]"

echo "[4/5] Running SQLite WAL database migrations..."
(cd backend && ../.venv/bin/alembic upgrade head)

echo "[5/5] Installing minimal frontend dependencies..."
(cd frontend && npm install)

echo "Linux setup complete."
