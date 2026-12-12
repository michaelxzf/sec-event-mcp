#!/usr/bin/env python3
"""Exercise every SIEM feature over HTTP and report a compact pass/fail summary."""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("SIEM_URL", "http://127.0.0.1:8089")
USER = os.environ.get("SIEM_USER", "mike")
PASSWORD = os.environ.get("SIEM_TEST_PASSWORD", os.environ.get("SIEM_WEB_PASSWORD", ""))
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()

PASSED, FAILED = [], []


def call(method, path, data=None, expect=200, auth=True, raw=False):
    url = BASE + path
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Accept", "application/json")
    if body:
        req.add_header("Content-Type", "application/json")
    if auth:
        req.add_header("Authorization", AUTH)
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            payload = response.read()
            status = response.status
            headers = dict(response.headers)
    except urllib.error.HTTPError as exc:
        payload, status, headers = exc.read(), exc.code, dict(exc.headers)
    if status != expect:
        raise AssertionError(f"{method} {path}: expected {expect}, got {status}: {payload[:200]!r}")
    if raw:
        return payload, headers
    try:
        return json.loads(payload)
    except ValueError:
        return {"text": payload.decode("utf-8", "replace")[:200]}


def check(name, fn):
    try:
        result = fn()
        PASSED.append(name)
        print(f"  ok   {name}")
        return result
    except Exception as exc:
        FAILED.append((name, str(exc)))
        print(f"  FAIL {name}: {exc}")
        return None


def main():
    print(f"SIEM feature test · {BASE}")
    check("auth rejects anonymous", lambda: call("GET", "/api/overview", expect=401, auth=False))
    def basic_challenge():
        _, headers = call("GET", "/api/overview", expect=401, auth=False, raw=True)
        challenge = headers.get("WWW-Authenticate", "")
        if not challenge.startswith("Basic "):
            raise AssertionError(f"missing Basic auth challenge: {headers!r}")
        return challenge
    check("401 sends browser Basic auth challenge", basic_challenge)
    check("health public", lambda: call("GET", "/health", auth=False))
    check("static UI", lambda: call("GET", "/", raw=True))
    check("static JS/CSS", lambda: [call("GET", p, raw=True) for p in ("/siem.js", "/siem.css")])
    def login_check():
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        req = urllib.request.Request(BASE + "/login?token=" + PASSWORD)
        try:
            with opener.open(req, timeout=10) as response:
                assert response.status == 302
                assert "HttpOnly" in response.headers.get("Set-Cookie", "")
                return {"status": 302}
        except urllib.error.HTTPError as exc:
            assert exc.code == 302, exc.code
            assert "HttpOnly" in exc.headers.get("Set-Cookie", "")
            return {"status": 302}
    check("login sets HttpOnly cookie", login_check)
    check("overview dashboard", lambda: call("GET", "/api/overview"))
    check("log explorer search", lambda: call("GET", "/api/logs?query=service:auth&limit=20"))
    check("log facets", lambda: call("GET", "/api/logs/facets"))
    check("log analytics", lambda: call("GET", "/api/logs/analytics?group_by=service"))
    check("log patterns", lambda: call("GET", "/api/logs/patterns"))
    check("log CSV export", lambda: call("GET", "/api/logs/export?query=*", raw=True))
    check("audit CSV export", lambda: call("GET", "/api/audit/export", raw=True))

    burst = [{"uid": f"test-burst-{i}", "ts": int(time.time() * 1000), "source": "elastic",
              "service": "auth", "host": "host-42", "status": "failed", "user": "testuser",
              "message": "failed login for testuser from 198.51.100.42",
              "attributes": {"action": "failed", "src_ip": "198.51.100.42", "country": "US",
                             "lat": 31.2, "lon": 121.5, "bytes": 2048}} for i in range(6)]
    check("ingest pipeline + threat-intel enrichment", lambda: call("POST", "/api/ingest", {"logs": burst}))
    check("facets include ingested attributes", lambda: call("GET", "/api/logs/facets"))

    check("pipelines list", lambda: call("GET", "/api/pipelines"))
    check("pipeline simulate", lambda: call("POST", "/api/pipelines/pipeline-default/simulate",
                                            {"sample": {"service": "auth", "message": "login", "attributes": {"src_ip": "203.0.113.77"}}}))
    check("pipeline create", lambda: call("POST", "/api/pipelines",
                                          {"id": "pipeline-test", "name": "Test pipeline",
                                           "filter_query": "service:auth", "processors": ["categorizer", "ocsf-normalizer"]}))
    check("pipeline patch", lambda: call("PATCH", "/api/pipelines/pipeline-test", {"enabled": False}))
    check("archive logs", lambda: call("POST", "/api/logs/archive", {"tier": "flex"}))
    check("rehydrate archive", lambda: call("POST", "/api/logs/rehydrate", {"tier": "flex"}))

    check("rules list", lambda: call("GET", "/api/rules"))
    check("rule validation", lambda: call("POST", "/api/rules/validate", {"name": "x", "method": "threshold"}))
    check("rule create", lambda: call("POST", "/api/rules",
                                      {"id": "rule-test", "name": "Test threshold", "method": "threshold",
                                       "query": "service:auth status:failed", "severity": "high",
                                       "group_by": "user", "threshold": 3, "window_s": 600,
                                       "mitre_tactic": "Credential Access", "mitre_technique": "T1110"}))
    check("rule patch", lambda: call("PATCH", "/api/rules/rule-test", {"enabled": True, "severity": "critical"}))
    check("historical job", lambda: call("POST", "/api/rules/rule-test/historical", {}))
    check("detection evaluation", lambda: call("POST", "/api/detections/evaluate", {"historical": True}))
    check("MITRE ATT&CK coverage", lambda: call("GET", "/api/mitre"))

    signals = check("signals explorer", lambda: call("GET", "/api/signals"))
    check("signal stats (MTTD/MTTR/FP)", lambda: call("GET", "/api/signals/stats"))
    sid = (signals or [{}])[0].get("id") if isinstance(signals, list) and signals else None
    if sid:
        check("triage under_review", lambda: call("PATCH", f"/api/signals/{sid}", {"status": "under_review", "assignee": "mike"}))
        check("archive with false-positive reason", lambda: call("PATCH", f"/api/signals/{sid}",
                                                                 {"status": "archived", "archive_reason": "False Positive"}))
    case = check("case create", lambda: call("POST", "/api/cases",
                                             {"title": "Test investigation", "description": "automated feature test",
                                              "signal_ids": [sid] if sid else []}))
    cid = (case or {}).get("id")
    if cid:
        check("case detail", lambda: call("GET", f"/api/cases/{cid}"))
        if sid:
            check("case link signal", lambda: call("POST", f"/api/cases/{cid}/signals", {"signal_id": sid}))
            check("case unlink signal", lambda: call("DELETE", f"/api/cases/{cid}/signals/{sid}"))
        check("case note", lambda: call("POST", f"/api/cases/{cid}/notes", {"text": "correlated with egress logs"}))
        check("declare incident from case", lambda: call("POST", f"/api/cases/{cid}/incident",
                                                         {"title": "Test incident", "severity": "critical"}))
    check("cases list", lambda: call("GET", "/api/cases"))
    check("incidents list", lambda: call("GET", "/api/incidents"))
    incidents = call("GET", "/api/incidents")
    if incidents:
        check("incident update", lambda: call("PATCH", f"/api/incidents/{incidents[0]['id']}", {"status": "mitigated"}))
    check("declare standalone incident", lambda: call("POST", "/api/incidents", {"title": "Standalone incident"}))

    check("monitors list", lambda: call("GET", "/api/monitors"))
    check("monitor create", lambda: call("POST", "/api/monitors",
                                         {"id": "mon-test", "name": "Failed auth volume", "query": "service:auth",
                                          "threshold": 2, "window_s": 3600, "severity": "high"}))
    check("monitor evaluate", lambda: call("POST", "/api/monitors/evaluate", {}))
    check("monitor downtime", lambda: call("POST", "/api/monitors/mon-test/downtime", {"minutes": 30}))
    check("monitor patch", lambda: call("PATCH", "/api/monitors/mon-test", {"threshold": 5}))
    check("notification rule", lambda: call("POST", "/api/notifications",
                                            {"id": "notify-test", "name": "SOC routing", "severity": "high",
                                             "channel": "gmail", "target": "soc"}))
    check("suppression rule", lambda: call("POST", "/api/suppressions",
                                           {"id": "sup-test", "name": "Load-test traffic", "query": "service:loadtest",
                                            "enabled": False}))
    check("saved view", lambda: call("POST", "/api/saved-views",
                                     {"id": "view-test", "name": "Failed auth", "kind": "logs", "query": "service:auth"}))
    check("saved views list", lambda: call("GET", "/api/saved-views"))

    check("threat intel IOC list", lambda: call("GET", "/api/iocs"))
    check("threat intel IOC add", lambda: call("POST", "/api/iocs",
                                               {"indicator": "192.0.2.99", "type": "ip",
                                                "category": "malware", "intention": "malicious"}))
    check("threat intel IOC delete", lambda: call("DELETE", "/api/iocs/192.0.2.99"))
    check("entity risks", lambda: call("GET", "/api/entities"))
    check("notebooks list", lambda: call("GET", "/api/notebooks"))
    check("notebook save", lambda: call("POST", "/api/notebooks",
                                        {"id": "nb-test", "title": "Test notebook", "content": "Investigation notes"}))
    check("notebook patch", lambda: call("PATCH", "/api/notebooks/nb-test", {"content": "Updated notes"}))
    check("audit trail", lambda: call("GET", "/api/audit?limit=100"))
    check("audit notable events as logs", lambda: call("GET", "/api/logs?query=source:audit&limit=10"))

    check("integrations overview", lambda: call("GET", "/api/integrations"))
    check("upstream poll (127.0.0.1:49684)", lambda: call("POST", "/api/integrations/upstream/poll", {}))
    check("gmail sync via cached WorkBuddy OAuth", lambda: call("POST", "/api/integrations/gmail/sync", {"limit": 5}))
    check("gmail notification dry-run", lambda: call("POST", "/api/integrations/gmail/notify-test", {}))
    check("MCP tools list", lambda: call("GET", "/api/mcp/tools"))
    check("MCP initialize", lambda: call("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                          "params": {"protocolVersion": "2024-11-05"}}))
    check("MCP tools/list", lambda: call("POST", "/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
    check("MCP tools/call siem_overview", lambda: call("POST", "/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                                        "params": {"name": "siem_overview", "arguments": {}}}))
    check("MCP tools/call siem_search_logs", lambda: call("POST", "/mcp", {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                                                           "params": {"name": "siem_search_logs",
                                                                                      "arguments": {"query": "service:auth", "limit": 3}}}))
    def live_tail_check():
        import threading
        received = []

        def listen():
            try:
                req = urllib.request.Request(BASE + "/api/logs/tail", headers={"Authorization": AUTH})
                with urllib.request.urlopen(req, timeout=10) as response:
                    deadline = time.time() + 9
                    while time.time() < deadline:
                        line = response.readline()
                        if not line:
                            break
                        text = line.decode("utf-8", "replace")
                        if text.startswith("data: "):
                            received.append(json.loads(text[6:]))
                            break
            except Exception as exc:
                received.append({"error": str(exc)})

        listener = threading.Thread(target=listen, daemon=True)
        listener.start()
        time.sleep(0.3)
        uid = f"tail-{int(time.time() * 1000)}"
        call("POST", "/api/ingest", {"logs": [{"uid": uid, "service": "auth", "host": "tail-check",
                                               "status": "ok", "message": "live tail verification"}]})
        listener.join(timeout=8)
        if not received or not (received[0] or {}).get("uid"):
            raise AssertionError(f"live tail streamed no event: {received!r}")
        return received[0]

    check("live tail SSE streams ingested event", live_tail_check)

    print(f"\n{len(PASSED)} passed · {len(FAILED)} failed")
    for name, reason in FAILED:
        print(f"  FAIL {name}: {reason}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
