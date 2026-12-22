#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "[MANTIS] Error: python3 (3.10+) is required." >&2
  exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
  echo "[MANTIS] Creating local virtual environment..."
  "$PYTHON_BIN" -m venv .venv
fi

echo "[MANTIS] Ensuring dependencies are installed from source..."
.venv/bin/python -m pip install -q --disable-pip-version-check -e .

echo "[MANTIS] Launching MANTIS locally on 127.0.0.1..."
exec .venv/bin/mantis "$@"
