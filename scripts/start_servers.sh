#!/usr/bin/env bash
# Start every MCP connector process required by config/settings.json (loopback only).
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
read -r PIDS DATA_DIR < <(python3 -c 'from sec_event_mcp.config import load_settings, resolve; s = load_settings(); print(resolve(s["pids_dir"]), resolve(s["data_dir"]))')
mkdir -p "$PIDS" "$DATA_DIR"

start() {
  local name="$1" command="$2" description="$3" port="$4"
  if [[ -f "${PIDS}/${name}.pid" ]] && kill -0 "$(cat "${PIDS}/${name}.pid")" 2>/dev/null; then
    echo "${name} already running (pid $(cat "${PIDS}/${name}.pid"))"
    return
  fi
  $command </dev/null >"${PIDS}/${name}.log" 2>&1 &
  echo $! >"${PIDS}/${name}.pid"
  echo "started ${name}: ${description} on 127.0.0.1:${port} (pid $!)"
}

while IFS='|' read -r name connector transport port command; do
  [[ -n "$name" ]] || continue
  if [[ -n "$command" ]]; then
    start "$name" "$command" "$connector/$transport" "$port"
  else
    start "$name" "python3 -m sec_event_mcp.server --connector $connector --transport $transport --port $port" "$connector/$transport" "$port"
  fi
done < <(python3 -m sec_event_mcp.launch)
