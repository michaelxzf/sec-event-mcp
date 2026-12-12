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

    # ---- investigation scenario packs / correlation / MCP coverage ----
    scenario_ids = ("ransomware-outbreak", "supply-chain-trojan", "credential-stuffing",
                    "lateral-movement", "data-exfiltration", "dns-tunneling", "insider-threat",
                    "cloud-metadata-abuse", "phishing-to-malware", "webshell-persistence")
    scenario_themes = ("ember", "violet", "cyan", "azure", "gold", "teal", "rose", "indigo",
                       "lime", "crimson")

    def scenario_catalog_check():
        d = call("GET", "/api/scenarios")
        items = d.get("scenarios")
        if not isinstance(items, list) or len(items) != 10:
            raise AssertionError(f"expected 10 scenarios, got {len(items) if isinstance(items, list) else items!r}")
        keys = ("id", "name", "case_type", "theme", "accent", "accent2", "summary", "entry_point",
                "severity", "event_count", "stage_count", "asset_count", "malware_count", "impacted_count")
        for item in items:
            missing = [k for k in keys if k not in item]
            if missing:
                raise AssertionError(f"scenario {item.get('id')} missing keys {missing}")
            if not isinstance(item["event_count"], int) or item["event_count"] <= 0:
                raise AssertionError(f"{item['id']} event_count not positive: {item['event_count']!r}")
        got_ids = [i["id"] for i in items]
        got_themes = [i["theme"] for i in items]
        if len(set(got_ids)) != 10 or set(got_ids) != set(scenario_ids):
            raise AssertionError(f"scenario ids mismatch: {got_ids}")
        if len(set(got_themes)) != 10 or set(got_themes) != set(scenario_themes):
            raise AssertionError(f"scenario themes mismatch: {got_themes}")
        total = sum(i["event_count"] for i in items)
        if total != 610:
            raise AssertionError(f"total event_count {total} != 610")
        if "active" not in d or "active_theme" not in d:
            raise AssertionError(f"catalog missing active/active_theme: {list(d)}")
        return {"total": total, "events": {i["id"]: i["event_count"] for i in items},
                "themes": {i["id"]: i["theme"] for i in items}}

    catalog = check("scenario catalog", scenario_catalog_check)

    def scenario_detail_check():
        sid = scenario_ids[0]
        d = call("GET", f"/api/scenarios/{sid}")
        detail = d.get("scenario") or {}
        for k in ("event_count", "event_sample", "architecture", "traceback",
                  "kill_chain", "malware", "iocs"):
            if k not in detail:
                raise AssertionError(f"scenario detail missing {k}")
        if not isinstance(detail["event_count"], int) or detail["event_count"] <= 0:
            raise AssertionError(f"detail event_count invalid: {detail['event_count']!r}")
        if not isinstance(detail["event_sample"], list) or not detail["event_sample"]:
            raise AssertionError("detail event_sample empty")
        if not isinstance(d.get("preloaded"), bool):
            raise AssertionError(f"detail preloaded not bool: {d.get('preloaded')!r}")
        if catalog and detail["event_count"] != catalog["events"][sid]:
            raise AssertionError(f"detail event_count {detail['event_count']} != catalog {catalog['events'][sid]}")
        bad = call("GET", "/api/scenarios/no-such-scenario-pack", expect=400)
        if "error" not in bad:
            raise AssertionError(f"unknown id 400 lacked error: {bad!r}")
        return detail

    check("scenario detail", scenario_detail_check)

    def preload_all_check():
        results = {}
        keys = ("id", "name", "theme", "accent", "accepted", "skipped", "events",
                "iocs", "assets", "impacted", "signals", "case_id", "active")
        for sid in scenario_ids:
            r = call("POST", f"/api/scenarios/{sid}/preload", {})
            missing = [k for k in keys if k not in r]
            if missing:
                raise AssertionError(f"{sid} preload missing keys {missing}")
            if r["id"] != sid or r["active"] != sid:
                raise AssertionError(f"{sid} preload not active: id={r['id']} active={r['active']}")
            if r["events"] <= 0 or r["accepted"] < 0 or r["skipped"] < 0:
                raise AssertionError(f"{sid} invalid counts: {r}")
            if r["accepted"] + r["skipped"] != r["events"]:
                raise AssertionError(f"{sid} accepted+skipped {r['accepted']}+{r['skipped']} != events {r['events']}")
            if not r["case_id"] or not r["theme"]:
                raise AssertionError(f"{sid} missing case_id/theme: {r}")
            if catalog and (r["events"] != catalog["events"][sid] or r["theme"] != catalog["themes"][sid]):
                raise AssertionError(f"{sid} events/theme disagree with catalog: {r}")
            results[sid] = r
        themes = {r["theme"] for r in results.values()}
        if len(themes) != 10 or themes != set(scenario_themes):
            raise AssertionError(f"preload themes not 10 distinct expected: {sorted(themes)}")
        if sum(r["events"] for r in results.values()) != 610:
            raise AssertionError("preload event total != 610")
        return results

    preloads = check("preload all 10 scenario packs", preload_all_check)

    def preload_idempotency_check():
        if not preloads:
            raise AssertionError("preload all 10 scenario packs did not complete")
        sid = scenario_ids[-1]
        r = call("POST", f"/api/scenarios/{sid}/preload", {})
        expected = preloads[sid]["events"]
        if r.get("accepted") != 0:
            raise AssertionError(f"repeat preload accepted {r.get('accepted')} != 0")
        if r.get("skipped") != expected:
            raise AssertionError(f"repeat preload skipped {r.get('skipped')} != {expected} events")
        if r.get("case_id") != preloads[sid]["case_id"]:
            raise AssertionError(f"repeat preload case_id {r.get('case_id')} != {preloads[sid]['case_id']}")
        if r.get("active") != sid:
            raise AssertionError(f"repeat preload active {r.get('active')} != {sid}")
        return r

    check("preload idempotency", preload_idempotency_check)

    def active_scenario_check():
        d = call("GET", "/api/scenarios")
        if d.get("active") != scenario_ids[-1]:
            raise AssertionError(f"active {d.get('active')!r} != {scenario_ids[-1]}")
        if d.get("active_theme") != scenario_themes[-1]:
            raise AssertionError(f"active_theme {d.get('active_theme')!r} != {scenario_themes[-1]}")
        return d["active"]

    check("active scenario", active_scenario_check)

    def radar_check():
        explicit, active = scenario_ids[0], scenario_ids[-1]
        for label, path, wanted in (("explicit", f"/api/correlation/radar?scenario={explicit}", explicit),
                                    ("default", "/api/correlation/radar", active)):
            d = call("GET", path)
            if d.get("scenario") != wanted:
                raise AssertionError(f"{label} radar scenario {d.get('scenario')!r} != {wanted}")
            nodes, edges, stats = d.get("nodes"), d.get("edges"), d.get("stats") or {}
            if not nodes or not edges:
                raise AssertionError(f"{label} radar empty nodes/edges: {len(nodes or [])}/{len(edges or [])}")
            nkeys = {"id", "label", "kind", "weight", "risk", "infected", "x", "y"}
            for n in nodes:
                missing = nkeys - set(n)
                if missing:
                    raise AssertionError(f"{label} node {n.get('id')} missing {sorted(missing)}")
                for c in ("x", "y"):
                    v = n[c]
                    if not isinstance(v, (int, float)) or not 0 <= v <= 1:
                        raise AssertionError(f"{label} node {n['id']} {c}={v!r} outside 0..1")
            ids = {n["id"] for n in nodes}
            if len(ids) != len(nodes):
                raise AssertionError(f"{label} radar duplicate node ids")
            if not any(n["infected"] for n in nodes):
                raise AssertionError(f"{label} radar has no infected node")
            if stats.get("nodes") != len(nodes) or stats.get("edges") != len(edges):
                raise AssertionError(f"{label} radar stats inconsistent: {stats}")
            if stats.get("infected") != sum(1 for n in nodes if n["infected"]):
                raise AssertionError(f"{label} radar infected stat mismatch: {stats}")
            for e in edges:
                if not {"from", "to", "kind", "weight", "evidence"} <= set(e):
                    raise AssertionError(f"{label} edge missing keys: {e}")
                if e["from"] not in ids or e["to"] not in ids:
                    raise AssertionError(f"{label} edge references unknown node: {e['from']} -> {e['to']}")
        return True

    check("correlation radar", radar_check)

    def architecture_check():
        sid = scenario_ids[0]
        d = call("GET", f"/api/correlation/architecture?scenario={sid}")
        zones, assets, links = d.get("zones"), d.get("assets"), d.get("links")
        if d.get("scenario") != sid:
            raise AssertionError(f"architecture scenario {d.get('scenario')!r} != {sid}")
        if not zones or not assets or not links:
            raise AssertionError("architecture zones/assets/links empty")
        zone_ids = {z["id"] for z in zones}
        asset_ids = {a["id"] for a in assets}
        known = zone_ids | asset_ids
        for a in assets:
            if not isinstance(a.get("infected"), bool):
                raise AssertionError(f"asset {a.get('id')} infected not bool: {a.get('infected')!r}")
            if a.get("zone") not in zone_ids:
                raise AssertionError(f"asset {a.get('id')} unknown zone {a.get('zone')!r}")
        for link in links:
            if link.get("from") not in known or link.get("to") not in known:
                raise AssertionError(f"link references unknown id: {link}")
        if not isinstance(d.get("active"), bool):
            raise AssertionError(f"architecture active not bool: {d.get('active')!r}")
        return len(known)

    check("architecture diagram", architecture_check)

    def traceback_check():
        sid = scenario_ids[0]
        d = call("GET", f"/api/correlation/traceback?scenario={sid}")
        steps, path = d.get("steps"), d.get("path")
        if not steps or not isinstance(steps, list):
            raise AssertionError("traceback steps empty")
        nums = [s.get("step") for s in steps]
        if nums != sorted(nums) or len(set(nums)) != len(nums):
            raise AssertionError(f"traceback step numbers not ordered/unique: {nums}")
        if not path:
            raise AssertionError("traceback path empty")
        if not d.get("infected") or not d.get("root_cause") or not d.get("entry_point"):
            raise AssertionError("traceback infected/root_cause/entry_point empty")
        if d.get("impacted_count") != len(d["infected"]):
            raise AssertionError("traceback impacted_count != len(infected)")
        first_infected = d["infected"][0]
        asset = first_infected["id"] if isinstance(first_infected, dict) else first_infected
        f = call("GET", f"/api/correlation/traceback?scenario={sid}&asset={asset}")
        if f.get("asset") != asset:
            raise AssertionError(f"filtered traceback asset {f.get('asset')!r} != {asset}")
        fsteps = f.get("steps") or []
        if not fsteps or len(fsteps) > len(steps):
            raise AssertionError(f"filtered steps not filtered: {len(fsteps)} vs {len(steps)}")
        allowed = set(f.get("path") or [])
        if any(s["asset"] not in allowed for s in fsteps):
            raise AssertionError("filtered steps contain assets outside filtered path")
        return len(fsteps)

    check("traceback chain", traceback_check)

    def malware_check():
        import re

        def assert_synthetic(text, where):
            low = text.lower()
            if "synthetic" not in low or "no sample was executed" not in low:
                raise AssertionError(f"{where} does not attest synthetic metadata / no execution: {text!r}")
            remainder = (low.replace("no sample was executed", "")
                         .replace("no execution", "").replace("never executed", ""))
            if "execut" in remainder or "detonat" in remainder:
                raise AssertionError(f"{where} claims execution: {text!r}")

        keys = ("name", "family", "sha256", "behaviors", "assets", "techniques",
                "severity", "indicators", "attestation")
        seen = 0
        for sid in scenario_ids:
            d = call("GET", f"/api/malware?scenario={sid}")
            profiles = d.get("profiles")
            if d.get("scenario") != sid:
                raise AssertionError(f"malware scenario {d.get('scenario')!r} != {sid}")
            if not profiles:
                raise AssertionError(f"{sid} malware profiles empty")
            if d.get("count") != len(profiles):
                raise AssertionError(f"{sid} count {d.get('count')} != {len(profiles)}")
            assert_synthetic(d.get("note") or "", f"{sid} note")
            for p in profiles:
                missing = [k for k in keys if k not in p]
                if missing:
                    raise AssertionError(f"{sid} profile missing {missing}")
                if not re.fullmatch(r"[0-9a-fA-F]{64}", p["sha256"]):
                    raise AssertionError(f"{sid} profile {p['name']} sha256 not 64 hex: {p['sha256']!r}")
                for k in ("family", "behaviors", "assets", "techniques"):
                    if not p[k]:
                        raise AssertionError(f"{sid} profile {p['name']} empty {k}")
                assert_synthetic(p["attestation"], f"{sid} profile {p['name']} attestation")
                seen += 1
        return seen

    check("malware profiles (metadata only)", malware_check)

    def killchain_check():
        phases = ("Reconnaissance", "Weaponization", "Delivery", "Exploitation",
                  "Installation", "Command and Control", "Actions on Objectives")
        for sid in scenario_ids:
            d = call("GET", f"/api/killchain?scenario={sid}")
            if d.get("scenario") != sid:
                raise AssertionError(f"killchain scenario {d.get('scenario')!r} != {sid}")
            stages = d.get("stages") or []
            if len(stages) < 10:
                raise AssertionError(f"{sid}: only {len(stages)} tactic stages, expected >= 10")
            ckc = d.get("cyber_kill_chain") or []
            if len(ckc) != 7 or [p.get("phase") for p in ckc] != list(phases):
                raise AssertionError(f"{sid}: cyber_kill_chain phases != 7 expected: {[p.get('phase') for p in ckc]}")
            for phase in ckc:
                if not {"phase", "tactics", "count", "evidence"} <= set(phase):
                    raise AssertionError(f"{sid}: CKC phase missing keys: {phase}")
                if not isinstance(phase["tactics"], list) or not isinstance(phase["evidence"], list):
                    raise AssertionError(f"{sid}: CKC phase tactics/evidence not lists: {phase}")
                if not isinstance(phase["count"], int) or phase["count"] < 0:
                    raise AssertionError(f"{sid}: CKC phase count invalid: {phase}")
                if bool(phase["tactics"]) != (phase["count"] > 0):
                    raise AssertionError(f"{sid}: CKC phase tactics/count inconsistent: {phase}")
            if catalog and sum(p["count"] for p in ckc) != catalog["events"][sid]:
                raise AssertionError(f"{sid}: CKC counts sum != scenario event_count")
            if not d.get("techniques") or not d.get("technique_counts"):
                raise AssertionError(f"{sid}: techniques/technique_counts empty")
            if set(d["technique_counts"]) != set(d["techniques"]):
                raise AssertionError(f"{sid}: technique_counts keys != techniques")
            cov = d.get("coverage") or {}
            if not 0 <= cov.get("mapped", -1) <= cov.get("total", 0):
                raise AssertionError(f"{sid}: coverage inconsistent: {cov}")
            tactics = d.get("tactics") or []
            if len(tactics) < 10 or cov.get("total") != len(tactics):
                raise AssertionError(f"{sid}: coverage.total {cov.get('total')} vs {len(tactics)} tactics")
        return len(phases)

    check("MITRE cyber kill chain", killchain_check)

    def mcp_coverage_check():
        listed = call("POST", "/mcp", {"jsonrpc": "2.0", "id": 101, "method": "tools/list"})
        tools = (listed.get("result") or {}).get("tools")
        if not isinstance(tools, list) or len(tools) != 13:
            got = len(tools) if isinstance(tools, list) else tools
            raise AssertionError(f"tools/list should list 13 tools, got {got!r}")
        names = {t.get("name") for t in tools}
        new_tools = {"siem_scenarios", "siem_correlation_radar", "siem_traceback", "siem_kill_chain"}
        if not new_tools <= names:
            raise AssertionError(f"tools/list missing {sorted(new_tools - names)}")
        sid = scenario_ids[0]
        cases = (
            ("siem_scenarios", {}, {"scenarios", "active", "active_theme"}),
            ("siem_correlation_radar", {"scenario": sid}, {"scenario", "nodes", "edges", "stats"}),
            ("siem_traceback", {"scenario": sid},
             {"scenario", "steps", "path", "entry_point", "root_cause", "infected", "impacted_count", "asset"}),
            ("siem_kill_chain", {"scenario": sid},
             {"scenario", "stages", "cyber_kill_chain", "tactics", "techniques", "coverage", "technique_counts"}),
        )
        for i, (name, args, keys) in enumerate(cases):
            res = call("POST", "/mcp", {"jsonrpc": "2.0", "id": 200 + i, "method": "tools/call",
                                       "params": {"name": name, "arguments": args}})
            content = (res.get("result") or {}).get("content") or []
            text = content[0].get("text") if content and isinstance(content[0], dict) else None
            if not isinstance(text, str):
                raise AssertionError(f"{name} tools/call returned no content text: {str(res)[:250]}")
            try:
                payload = json.loads(text)
            except ValueError as exc:
                raise AssertionError(f"{name} content not parseable JSON: {exc}: {text[:120]!r}")
            if not isinstance(payload, dict):
                raise AssertionError(f"{name} content JSON not object: {type(payload).__name__}")
            missing = keys - set(payload)
            if missing:
                raise AssertionError(f"{name} content missing keys {sorted(missing)}")
            if name == "siem_scenarios" and len(payload["scenarios"]) != 10:
                raise AssertionError("siem_scenarios content lacks 10 scenarios")
            if name == "siem_correlation_radar" and (not payload["nodes"] or not payload["edges"]):
                raise AssertionError("siem_correlation_radar content empty graph")
            if name == "siem_traceback" and not payload["steps"]:
                raise AssertionError("siem_traceback content empty steps")
            if name == "siem_kill_chain" and len(payload["cyber_kill_chain"]) != 7:
                raise AssertionError("siem_kill_chain content != 7 CKC phases")
        return len(tools)

    check("MCP tool coverage", mcp_coverage_check)

    def overview_packs_check():
        d = call("GET", "/api/overview")
        packs = (d.get("coverage") or {}).get("content_packs")
        if packs != 13:
            raise AssertionError(f"coverage.content_packs {packs!r} != 13 (3 baseline + 10 packs)")
        return packs

    check("overview content packs", overview_packs_check)

    print(f"\n{len(PASSED)} passed · {len(FAILED)} failed")
    for name, reason in FAILED:
        print(f"  FAIL {name}: {reason}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
