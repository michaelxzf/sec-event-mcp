#!/usr/bin/env bash
# Start Tencent's official cls-mcp-server (query side) in HTTP mode.
# The VM has Node 18, the package requires >=20, so run it via npx node@22.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -f config/cls.env ]]; then
  set -a
  . config/cls.env
  set +a
fi
PORT="$(python3 -c 'from sec_event_mcp.config import load_settings; print(load_settings()["cls"]["mcp"]["port"])')"
PIDS="$(python3 -c 'from sec_event_mcp.config import load_settings, resolve; print(resolve(load_settings()["pids_dir"]))')"
CLS_DIR="$ROOT/.cls-mcp"
mkdir -p "$PIDS" "$CLS_DIR"
if [[ -f "$PIDS/cls-mcp-server.pid" ]] && kill -0 "$(cat "$PIDS/cls-mcp-server.pid")" 2>/dev/null; then
  echo "cls-mcp-server already running (pid $(cat "$PIDS/cls-mcp-server.pid")) on port $PORT"
  exit 0
fi
if [[ ! -f "$CLS_DIR/node_modules/cls-mcp-server/package.json" ]]; then
  npm install --prefix "$CLS_DIR" --silent cls-mcp-server@latest
fi
ENTRY="$(find "$CLS_DIR/node_modules/cls-mcp-server" -path '*/dist/index.js' | head -1)"
[[ -n "$ENTRY" ]] || { echo "cls-mcp-server entry point not found"; exit 1; }
export TRANSPORT=http PORT TZ=Asia/Shanghai TENCENTCLOUD_API_BASE_HOST=tencentcloudapi.com
export TENCENTCLOUD_SECRET_ID TENCENTCLOUD_SECRET_KEY
npx -y node@22 "$ENTRY" </dev/null >"$PIDS/cls-mcp-server.log" 2>&1 &
echo $! >"$PIDS/cls-mcp-server.pid"
echo "started official cls-mcp-server on 127.0.0.1:$PORT/mcp (pid $!)"
