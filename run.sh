#!/bin/sh
# linkatlas — OSINT link-analysis graph at http://127.0.0.1:8383
set -e
cd "$(dirname "$0")"
export PATH="/opt/homebrew/bin:$HOME/.local/bin:$PATH"
if [ ! -x .venv/bin/python ]; then
  echo "[linkatlas] creating venv + installing deps (first run)…"
  uv venv --python 3.12 .venv >/dev/null
  uv pip install --python .venv/bin/python -r requirements.txt >/dev/null
fi
exec .venv/bin/python -m uvicorn server:app --host 127.0.0.1 --port 8383 "$@"