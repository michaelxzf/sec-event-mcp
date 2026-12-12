#!/usr/bin/env bash
# Start the Datadog-like SIEM console using config/siem.settings.json.
# Credentials come from the environment or the VM-only config/web.auth.env (mode 600, gitignored).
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
read -r HOST PORT PIDS < <(python3 -c 'import json; c=json.load(open("config/siem.settings.json")); print(c["host"], c["port"], ".pids")')
mkdir -p "$PIDS"
if [[ -f "$PIDS/siem.pid" ]] && kill -0 "$(cat "$PIDS/siem.pid")" 2>/dev/null; then
  echo "SIEM already running (pid $(cat "$PIDS/siem.pid")) on http://$HOST:$PORT"
  exit 0
fi
python3 -m siem.server --host "$HOST" --port "$PORT" </dev/null >"$PIDS/siem.log" 2>&1 &
echo $! >"$PIDS/siem.pid"
echo "started SIEM console: http://$HOST:$PORT (pid $!)"
