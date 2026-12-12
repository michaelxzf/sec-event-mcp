"""Standalone stdlib HTTP server for the Datadog-like SIEM.

Run: python3 -m siem.server [--host 0.0.0.0] [--port 8089]
Auth: Basic (SIEM_WEB_PASSWORD / SEC_EVENT_WEB_PASSWORD) or a one-click session cookie.
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from siem.core import ROOT, ROLE_PERMISSIONS, Siem  # noqa: E402

CONFIG_PATH = ROOT / "config" / "siem.settings.json"
SIEM: Siem = None  # initialized in main()
SESSIONS: dict[str, str] = {}
STATIC = ROOT / "web"


def password() -> str:
    return os.environ.get("SIEM_WEB_PASSWORD") or os.environ.get("SEC_EVENT_WEB_PASSWORD") or ""


class Handler(BaseHTTPRequestHandler):
    server_version = "SiemConsole/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("SIEM_VERBOSE"):
            super().log_message(fmt, *args)

    # ---------- helpers ----------
    def _send(self, code, body, content_type="application/json; charset=utf-8", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def json(self, value, code=200, headers=None):
        self._send(code, json.dumps(value, ensure_ascii=False, default=str), headers=headers)

    def error(self, code, message, headers=None):
        self.json({"error": message, "status": code}, code, headers=headers)

    def query(self) -> dict:
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).items()}

    def route_path(self) -> str:
        return urllib.parse.urlparse(self.path).path

    def body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        raw = self.rfile.read(min(length, 8 * 1024 * 1024))
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def actor(self) -> str:
        return self._actor

    def authorized(self) -> bool:
        self._actor = "anonymous"
        cfg = SIEM.cfg
        user = cfg.get("auth", {}).get("username", "mike")
        pwd = password()
        if self.route_path() == "/login":
            return True
        if self.route_path() in ("/api/health", "/health"):
            return True
        if not cfg.get("auth", {}).get("enabled", True):
            self._actor = os.environ.get("SIEM_ROLE", cfg.get("role", "admin"))
            return True
        if not pwd:
            self.error(503, "SIEM_WEB_PASSWORD is not set; panel fails closed")
            return False
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                name, token = decoded.split(":", 1)
                ok = name == user and secrets.compare_digest(token, pwd)
            except (ValueError, UnicodeDecodeError):
                ok = False
        cookie = self.headers.get("Cookie", "")
        match = re.search(r"siem_session=([a-f0-9]+)", cookie)
        if match and match.group(1) in SESSIONS:
            ok = True
        if not ok:
            self.error(401, "authentication required",
                       headers={"WWW-Authenticate": 'Basic realm="SIEM Console", charset="UTF-8"'})
            return False
        self._actor = user
        return True

    def permitted(self, method: str) -> bool:
        role = os.environ.get("SIEM_ROLE", SIEM.cfg.get("role", "admin"))
        perms = ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["viewer"])
        if "*" in perms:
            return True
        resource = self.route_path().split("/")[2] if self.route_path().startswith("/api/") else "logs"
        resource = {"iocs": "signals", "entities": "signals", "mcp": "integrations",
                    "mitre": "rules", "audit": "audit", "saved-views": "logs",
                    "notifications": "integrations", "suppressions": "integrations",
                    "scenarios": "logs", "correlation": "logs", "malware": "signals",
                    "killchain": "rules"}.get(resource, resource)
        need = f"{resource}:{'read' if method == 'GET' else 'write'}"
        return need in perms

    def csv(self, rows, filename):
        buf = io.StringIO()
        if rows:
            writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            for row in rows:
                writer.writerow({k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in row.items()})
        self._send(200, buf.getvalue(), "text/csv; charset=utf-8",
                   {"Content-Disposition": f'attachment; filename="{filename}"'})

    # ---------- entry points ----------
    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PATCH(self):
        self.dispatch("PATCH")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def do_OPTIONS(self):
        self._send(204, "", headers={"Allow": "GET, POST, PATCH, DELETE, OPTIONS"})

    def dispatch(self, method: str):
        if not self.authorized():
            return
        path = self.route_path()
        q = self.query()
        if path == "/login":
            return self.login()
        if path in ("/health", "/api/health"):
            return self.json(SIEM.health())
        if path == "/mcp" and method == "POST":
            return self.mcp()
        if path == "/":
            return self.static("siem.html")
        if path in ("/siem.js", "/siem.css"):
            return self.static(path.lstrip("/"))
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            if name in ("siem.js", "siem.css", "siem.html"):
                return self.static(name)
        if path == "/api/logs/tail":
            return self.tail()
        if not self.permitted(method):
            return self.error(403, f"role lacks permission for {method} {path}")
        try:
            result = self.route(method, path, q, self.body() if method in ("POST", "PATCH") else {})
            if result is None:
                return self.error(404, f"unknown route: {method} {path}")
            if isinstance(result, tuple) and len(result) == 2 and result[0] == "__csv__":
                return self.csv(result[1]["rows"], result[1]["filename"])
            return self.json(result)
        except (KeyError, ValueError, TypeError) as exc:
            return self.error(400, str(exc))
        except Exception as exc:  # keep the console usable and surface the reason
            SIEM.audit(self.actor(), "api.error", path, type(exc).__name__, method=method)
            return self.error(500, f"{type(exc).__name__}: {exc}")

    def login(self):
        token = self.query().get("token", "")
        if password() and secrets.compare_digest(token, password()):
            sid = secrets.token_hex(24)
            SESSIONS[sid] = SIEM.cfg.get("auth", {}).get("username", "mike")
            return self._send(302, "", headers={"Location": "/", "Set-Cookie":
                              f"siem_session={sid}; HttpOnly; SameSite=Lax; Path=/"})
        return self.error(401, "invalid login token")

    def static(self, name: str):
        path = STATIC / name
        if not path.exists():
            return self.error(404, f"missing static asset {name}")
        ctype = "text/html; charset=utf-8" if name.endswith(".html") else (
            "application/javascript; charset=utf-8" if name.endswith(".js") else "text/css; charset=utf-8")
        self._send(200, path.read_text(encoding="utf-8"), ctype)

    def tail(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        sub = SIEM.subscribe()
        try:
            self.wfile.write(b": live tail connected\n\n")
            self.wfile.flush()
            deadline = time.time() + 60
            while time.time() < deadline:
                try:
                    item = sub.get(timeout=5)
                    payload = json.dumps(item, ensure_ascii=False, default=str)
                    self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                except Exception:
                    self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            SIEM.unsubscribe(sub)

    def mcp(self):
        req = self.body()
        method = req.get("method")
        rid = req.get("id")
        if method == "initialize":
            return self.json({"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": req.get("params", {}).get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}}, "serverInfo": {"name": "sec-event-siem", "version": "1.0"}}})
        if method == "tools/list":
            return self.json({"jsonrpc": "2.0", "id": rid, "result": {"tools": SIEM.mcp_tools()}})
        if method == "tools/call":
            params = req.get("params", {})
            try:
                result = SIEM.mcp_call(params.get("name", ""), params.get("arguments", {}))
                return self.json({"jsonrpc": "2.0", "id": rid,
                                  "result": {"content": [{"type": "text", "text": json.dumps(result, default=str)}]}})
            except ValueError as exc:
                return self.json({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": str(exc)}})
        return self.json({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})

    # ---------- routing ----------
    def route(self, method, path, q, data):
        s = SIEM
        actor = self.actor()
        # ---- logs & ingest ----
        if path == "/api/overview" and method == "GET":
            return s.overview()
        if path == "/api/logs" and method == "GET":
            return s.search(q.get("query", "*"), q.get("limit", 200), q.get("from", 0), q.get("to"),
                            q.get("tier"), actor)
        if path == "/api/logs/facets":
            return s.facets()
        if path == "/api/logs/analytics":
            return s.analytics(q.get("query", "*"), q.get("group_by", "service"), q.get("measure", "count"))
        if path == "/api/logs/patterns":
            return s.patterns(q.get("query", "*"))
        if path == "/api/logs/export":
            rows = s.search(q.get("query", "*"), 1000)["items"]
            return ("__csv__", {"rows": [{k: r.get(k) for k in ("ts", "uid", "source", "service", "host",
                     "status", "user", "message", "tier", "pipeline")} for r in rows], "filename": "siem-logs.csv"})
        if path == "/api/ingest" and method == "POST":
            return s.ingest(data, source=data.get("source") or "api")
        if path == "/api/logs/archive" and method == "POST":
            return s.archive_logs(data.get("before_ts"), data.get("tier", "flex"))
        if path == "/api/logs/rehydrate" and method == "POST":
            return s.rehydrate(data.get("tier", "flex"))
        # ---- detection rules & MITRE ----
        if path == "/api/rules" and method == "GET":
            return s.rules()
        if path == "/api/rules" and method == "POST":
            return s.save_rule(data, actor)
        if path == "/api/rules/validate" and method == "POST":
            return s.validate_rule(data)
        if path == "/api/mitre":
            return s.mitre()
        if path == "/api/detections/evaluate" and method == "POST":
            return s.evaluate_rules(historical=bool(data.get("historical")))
        m = re.fullmatch(r"/api/rules/([^/]+)", path)
        if m:
            rid = urllib.parse.unquote(m.group(1))
            if method == "PATCH":
                return s.save_rule({"id": rid, **data}, actor)
            if method == "DELETE":
                return {"deleted": s.delete_rule(rid, actor)}
        m = re.fullmatch(r"/api/rules/([^/]+)/historical", path)
        if m and method == "POST":
            return s.evaluate_rules(only=urllib.parse.unquote(m.group(1)), historical=True)
        # ---- signals ----
        if path == "/api/signals" and method == "GET":
            return s.signals(q.get("status"), q.get("severity"), q.get("limit", 500))
        if path == "/api/signals/stats":
            return s.signal_stats()
        m = re.fullmatch(r"/api/signals/([^/]+)", path)
        if m and method == "PATCH":
            return s.triage(urllib.parse.unquote(m.group(1)), data, actor) or {"error": "signal not found"}
        # ---- cases ----
        if path == "/api/cases" and method == "GET":
            return s.cases()
        if path == "/api/cases" and method == "POST":
            return s.create_case(data, actor)
        m = re.fullmatch(r"/api/cases/([^/]+)", path)
        if m and method == "GET":
            return s.case(urllib.parse.unquote(m.group(1))) or {"error": "case not found"}
        m = re.fullmatch(r"/api/cases/([^/]+)/signals", path)
        if m and method == "POST":
            return s.link_signal(urllib.parse.unquote(m.group(1)), data.get("signal_id", ""), actor=actor)
        m = re.fullmatch(r"/api/cases/([^/]+)/signals/([^/]+)", path)
        if m and method == "DELETE":
            return s.link_signal(urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2)), True, actor)
        m = re.fullmatch(r"/api/cases/([^/]+)/notes", path)
        if m and method == "POST":
            return s.add_note(urllib.parse.unquote(m.group(1)), data.get("text", ""), actor)
        m = re.fullmatch(r"/api/cases/([^/]+)/incident", path)
        if m and method == "POST":
            return s.declare_incident(data, urllib.parse.unquote(m.group(1)), actor)
        # ---- incidents ----
        if path == "/api/incidents" and method == "GET":
            return s.incidents()
        if path == "/api/incidents" and method == "POST":
            return s.declare_incident(data, actor=actor)
        m = re.fullmatch(r"/api/incidents/([^/]+)", path)
        if m and method == "PATCH":
            return s.update_incident(urllib.parse.unquote(m.group(1)), data, actor) or {"error": "incident not found"}
        # ---- monitors ----
        if path == "/api/monitors" and method == "GET":
            return s.monitors()
        if path == "/api/monitors" and method == "POST":
            return s.save_monitor(data, actor)
        if path == "/api/monitors/evaluate" and method == "POST":
            return {"fired": s.evaluate_monitors()}
        m = re.fullmatch(r"/api/monitors/([^/]+)", path)
        if m and method == "PATCH":
            return s.save_monitor({"id": urllib.parse.unquote(m.group(1)), **data}, actor)
        m = re.fullmatch(r"/api/monitors/([^/]+)/downtime", path)
        if m and method == "POST":
            return s.downtime(urllib.parse.unquote(m.group(1)), data.get("minutes", 60), actor)
        # ---- threat intel / entities ----
        if path == "/api/iocs" and method == "GET":
            return s.iocs()
        if path == "/api/iocs" and method == "POST":
            return s.save_ioc(data, actor)
        m = re.fullmatch(r"/api/iocs/([^/]+)", path)
        if m and method == "DELETE":
            return {"deleted": s.delete_ioc(urllib.parse.unquote(m.group(1)), actor)}
        if path == "/api/entities":
            return s.entities()
        # ---- pipelines ----
        if path == "/api/pipelines" and method == "GET":
            return s.pipelines()
        if path == "/api/pipelines" and method == "POST":
            return s.save_pipeline(data, actor)
        m = re.fullmatch(r"/api/pipelines/([^/]+)", path)
        if m and method == "PATCH":
            return s.save_pipeline({"id": urllib.parse.unquote(m.group(1)), **data}, actor)
        m = re.fullmatch(r"/api/pipelines/([^/]+)/simulate", path)
        if m and method == "POST":
            return s.simulate_pipeline(urllib.parse.unquote(m.group(1)), data.get("sample", {}))
        # ---- audit trail ----
        if path == "/api/audit" and method == "GET":
            return s.audit_rows(q.get("actor"), q.get("action"), q.get("limit", 500))
        if path == "/api/audit/export":
            return ("__csv__", {"rows": [{k: r.get(k) for k in ("ts", "actor", "action", "resource",
                     "status", "method", "notable")} for r in s.audit_rows(limit=1000)], "filename": "siem-audit.csv"})
        # ---- notebooks ----
        if path == "/api/notebooks" and method == "GET":
            return s.notebooks()
        if path == "/api/notebooks" and method == "POST":
            return s.save_notebook(data, actor)
        m = re.fullmatch(r"/api/notebooks/([^/]+)", path)
        if m and method == "PATCH":
            return s.save_notebook({"id": urllib.parse.unquote(m.group(1)), **data}, actor)
        # ---- settings-like collections ----
        if path == "/api/saved-views" and method == "GET":
            return s.views(q.get("kind"))
        if path == "/api/saved-views" and method == "POST":
            return s.save_view(data, actor)
        if path == "/api/notifications" and method == "GET":
            return s.notifications()
        if path == "/api/notifications" and method == "POST":
            return s.save_notification(data, actor)
        if path == "/api/suppressions" and method == "GET":
            return s.suppressions()
        if path == "/api/suppressions" and method == "POST":
            return s.save_suppression(data, actor)
        # ---- integrations / MCP ----
        if path == "/api/integrations" and method == "GET":
            return {"integrations": s.integrations(), "upstream": s.cfg.get("upstream_url"),
                    "workbuddy_mcp": s.workbuddy_mcp_servers(), "gmail": s.gmail_status(),
                    "saved_views": s.views(), "notifications": s.notifications(),
                    "suppressions": s.suppressions(), "mcp_tools": s.mcp_tools()}
        if path == "/api/integrations/upstream/poll" and method == "POST":
            return s.upstream_poll()
        if path == "/api/integrations/gmail/sync" and method == "POST":
            return s.gmail_sync(data.get("limit", 10))
        if path == "/api/integrations/gmail/notify-test" and method == "POST":
            return s.gmail_notify_test(bool(data.get("send")))
        if path == "/api/mcp/tools":
            return {"tools": s.mcp_tools()}
        # ---- investigation scenario packs / correlation ----
        if path == "/api/scenarios" and method == "GET":
            return s.scenarios()
        m = re.fullmatch(r"/api/scenarios/([^/]+)/preload", path)
        if m and method == "POST":
            return s.preload_scenario(urllib.parse.unquote(m.group(1)), actor)
        m = re.fullmatch(r"/api/scenarios/([^/]+)", path)
        if m and method == "GET":
            return s.scenario_detail(urllib.parse.unquote(m.group(1)))
        if path == "/api/correlation/radar" and method == "GET":
            return s.correlation_radar(q.get("scenario"))
        if path == "/api/correlation/architecture" and method == "GET":
            return s.architecture(q.get("scenario"))
        if path == "/api/correlation/traceback" and method == "GET":
            return s.traceback(q.get("scenario"), q.get("asset"))
        if path == "/api/malware" and method == "GET":
            return s.malware_profiles(q.get("scenario"))
        if path == "/api/killchain" and method == "GET":
            return s.kill_chain(q.get("scenario"))
        return None


def main():
    global SIEM
    ap = argparse.ArgumentParser(description="Datadog-like SIEM console")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--config", default=str(CONFIG_PATH))
    args = ap.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    env = ROOT / "config" / "web.auth.env"
    if env.exists() and not password():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("SEC_EVENT_WEB_PASSWORD="):
                os.environ["SIEM_WEB_PASSWORD"] = line.split("=", 1)[1].strip().strip('"').strip("'")
    SIEM = Siem(cfg)
    host = args.host or cfg.get("host", "0.0.0.0")
    port = args.port or int(cfg.get("port", 8089))
    SIEM.upstream_poll()
    SIEM.workbuddy_mcp_servers()
    SIEM.gmail_status()
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print(f"SIEM console listening on http://{host}:{port} (upstream {cfg.get('upstream_url')})", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
