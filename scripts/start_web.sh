#!/usr/bin/env bash
# Start the control panel using the host/port from config/settings.json.
# Public deployments load credentials from config/web.auth.env (gitignored, mode 600).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
for ENV_FILE in "$ROOT/config/web.auth.env" "$ROOT/config/cls.env"; do
  if [[ -f "$ENV_FILE" ]]; then
    set -a
    . "$ENV_FILE"
    set +a
  fi
done
python3 -c 'from sec_event_mcp.config import load_settings, validate; validate(load_settings())'
read -r HOST PORT PIDS < <(python3 -c 'from sec_event_mcp.config import load_settings, resolve; s = load_settings(); print(s["web"]["host"], s["web"]["port"], resolve(s["pids_dir"]))')
mkdir -p "$PIDS"
if [[ -f "$PIDS/web.pid" ]] && kill -0 "$(cat "$PIDS/web.pid")" 2>/dev/null; then
  echo "web already running (pid $(cat "$PIDS/web.pid")) on http://$HOST:$PORT"
  exit 0
fi
python3 -m uvicorn sec_event_mcp.web:app --host "$HOST" --port "$PORT" </dev/null >"$PIDS/web.log" 2>&1 &
echo $! >"$PIDS/web.pid"
echo "started web UI: http://$HOST:$PORT (pid $!)"
