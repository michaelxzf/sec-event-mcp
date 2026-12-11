#!/usr/bin/env bash
# Start the CLS auto-stream daemon (cursor-based, config-driven).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -f config/cls.env ]]; then
  set -a
  . config/cls.env
  set +a
fi
PIDS="$(python3 -c 'from sec_event_mcp.config import load_settings, resolve; print(resolve(load_settings()["pids_dir"]))')"
mkdir -p "$PIDS"
if [[ -f "$PIDS/cls-stream.pid" ]] && kill -0 "$(cat "$PIDS/cls-stream.pid")" 2>/dev/null; then
  echo "cls-stream already running (pid $(cat "$PIDS/cls-stream.pid"))"
  exit 0
fi
python3 -m sec_event_mcp.cls_stream </dev/null >"$PIDS/cls-stream.log" 2>&1 &
echo $! >"$PIDS/cls-stream.pid"
echo "started CLS auto-stream (pid $!)"
