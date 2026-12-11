#!/usr/bin/env bash
# Start every MCP connector process required by config/settings.json (loopback only).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
read -r PIDS DATA_DIR < <(python3 -c 'from sec_event_mcp.config import load_settings, resolve; s = load_settings(); print(resolve(s["pids_dir"]), resolve(s["data_dir"]))')
mkdir -p "$PIDS" "$DATA_DIR"

start() {
  local name="$1" connector="$2" transport="$3" port="$4"
  if [[ -f "${PIDS}/${name}.pid" ]] && kill -0 "$(cat "${PIDS}/${name}.pid")" 2>/dev/null; then
    echo "${name} already running (pid $(cat "${PIDS}/${name}.pid"))"
    return
  fi
  python3 -m sec_event_mcp.server --connector "$connector" --transport "$transport" --port "$port" \
    </dev/null >"${PIDS}/${name}.log" 2>&1 &
  echo $! >"${PIDS}/${name}.pid"
  echo "started ${name}: ${connector}/${transport} on 127.0.0.1:${port} (pid $!)"
}

while IFS='|' read -r name connector transport port; do
  [[ -n "$name" ]] && start "$name" "$connector" "$transport" "$port"
done < <(python3 -m sec_event_mcp.launch)
