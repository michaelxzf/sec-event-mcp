#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PIDS="$(python3 -c 'from sec_event_mcp.config import load_settings, resolve; print(resolve(load_settings()["pids_dir"]))')"
for pidfile in "$PIDS"/*.pid; do
  [[ -f "$pidfile" ]] || continue
  pid="$(cat "$pidfile")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" && echo "stopped ${pidfile} (pid ${pid})"
  fi
  rm -f "$pidfile"
done
