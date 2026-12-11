#!/usr/bin/env bash
# Start the three MCP connectors on loopback (streamable-http) plus one SSE
# endpoint for the cross-transport polling test.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p .pids data

start() {
  local name="$1" connector="$2" transport="$3" port="$4"
  if [[ -f ".pids/${name}.pid" ]] && kill -0 "$(cat ".pids/${name}.pid")" 2>/dev/null; then
    echo "${name} already running (pid $(cat ".pids/${name}.pid"))"
    return
  fi
  python3 -m sec_event_mcp.server --connector "$connector" --transport "$transport" --port "$port" \
    </dev/null >".pids/${name}.log" 2>&1 &
  echo $! >".pids/${name}.pid"
  echo "started ${name}: ${connector}/${transport} on 127.0.0.1:${port} (pid $!)"
}

start elastic elastic streamable-http 8801
start splunk  splunk  streamable-http 8802
start wazuh   wazuh   streamable-http 8803
start splunk-sse splunk sse 8902
