"""Datadog-like SIEM core: ingest pipelines, log exploration, detections and SOC workflows.

Stdlib only (sqlite3 + urllib), so the service runs anywhere the repository runs.
No credentials are stored in this package; connectors read them from the local
WorkBuddy cache at runtime and never print them.
"""
from __future__ import annotations

import base64
import json
import math
import queue
import re
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from siem.scenarios import SCENARIOS, get_scenario
except ImportError:  # standalone import from inside the siem directory
    from scenarios import SCENARIOS, get_scenario

ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()

TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution",
           "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
           "Discovery", "Lateral Movement", "Collection", "Command and Control",
           "Exfiltration", "Impact"]

DEFAULT_RULES = [
    {"id": "rule-brute-force", "name": "Repeated failed authentication", "method": "threshold",
     "query": "service:auth status:failed", "severity": "high", "group_by": "user",
     "threshold": 3, "window_s": 600, "mitre_tactic": "Credential Access", "mitre_technique": "T1110",
     "playbook": "Verify the account, check for a successful login from the same IP, then reset credentials."},
    {"id": "rule-new-country", "name": "First-seen sign-in location", "method": "new_value",
     "query": "service:auth action:login", "severity": "medium", "group_by": "user",
     "learn_field": "country", "window_s": 86400, "mitre_tactic": "Initial Access", "mitre_technique": "T1078",
     "playbook": "Confirm travel or corporate VPN with the user before closing."},
    {"id": "rule-egress-spike", "name": "Egress volume anomaly", "method": "anomaly",
     "query": "service:egress", "severity": "medium", "group_by": "host",
     "threshold": 3.0, "window_s": 3600, "mitre_tactic": "Exfiltration", "mitre_technique": "T1041",
     "playbook": "Inspect destination, bytes and process owner; compare with the change calendar."},
    {"id": "rule-content-outlier", "name": "Unusual command-line content", "method": "content_anomaly",
     "query": "service:endpoint", "severity": "low", "group_by": "host",
     "threshold": 0.18, "window_s": 3600, "mitre_tactic": "Execution", "mitre_technique": "T1059",
     "playbook": "Review the full command line and parent process before triage."},
    {"id": "rule-impossible-travel", "name": "Impossible travel", "method": "impossible_travel",
     "query": "service:auth action:login", "severity": "critical", "group_by": "user",
     "threshold": 900, "window_s": 3600, "mitre_tactic": "Initial Access", "mitre_technique": "T1078",
     "playbook": "Check for credential sharing, VPN exit changes or token replay; contact the user."},
    {"id": "rule-third-party", "name": "Third-party alert forwarding", "method": "third_party",
     "query": "source:external-alert", "severity": "high", "group_by": "host",
     "threshold": 1, "window_s": 3600, "mitre_tactic": "Detection", "mitre_technique": "T1595",
     "playbook": "Validate the vendor alert against local telemetry before opening a case."},
    {"id": "rule-audit-drift", "name": "SIEM audit: detection rule disabled", "method": "threshold",
     "query": "source:audit action:rule.disable", "severity": "medium", "group_by": "actor",
     "threshold": 1, "window_s": 3600, "mitre_tactic": "Defense Evasion", "mitre_technique": "T1562",
     "playbook": "Confirm the change was authorized; re-enable the rule if not."},
]

DEFAULT_IOCS = [
    ("203.0.113.77", "ip", "scanner", "suspicious", "local reference catalog"),
    ("198.51.100.42", "ip", "tor", "malicious", "local reference catalog"),
    ("10.20.4.8", "ip", "corp_vpn", "benign", "local reference catalog"),
]

ROLE_PERMISSIONS = {
    "admin": ["*"],
    "analyst": ["logs:read", "logs:write", "signals:read", "signals:write", "cases:write",
                "incidents:write", "notebooks:write", "rules:read", "monitors:read",
                "audit:read", "integrations:read", "pipelines:read"],
    "viewer": ["logs:read", "signals:read", "rules:read", "monitors:read", "audit:read",
               "integrations:read", "pipelines:read"],
}


def now_ms() -> int:
    return int(time.time() * 1000)


def jd(value) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def jl(value, default=None):
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class Siem:
    """Single-process SIEM state and detection engine."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        path = Path(str(cfg.get("db", "data/siem.db")))
        if not path.is_absolute():
            path = ROOT / path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.listeners: list[queue.Queue] = []
        self.gmail_access_token = None
        self.gmail_oauth_error = None
        self._schema()
        self._seed()

    # ---------- storage helpers ----------
    def q(self, sql: str, args=()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql: str, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql: str, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def state(self, key: str, default=None):
        row = self.one("select v from state where k=?", (key,))
        return jl(row["v"], default) if row else default

    def set_state(self, key: str, value) -> None:
        self.x("insert into state(k,v) values(?,?) on conflict(k) do update set v=excluded.v", (key, jd(value)))

    def _schema(self) -> None:
        self.db.executescript("""
        create table if not exists logs(
          id integer primary key autoincrement, ts integer, uid text unique, source text,
          service text, host text, status text, user text, message text, tier text default 'standard',
          attributes text, facets text, threat_intel text, ocsf text, pipeline text);
        create index if not exists logs_ts on logs(ts);
        create index if not exists logs_service on logs(service);
        create table if not exists rules(id text primary key, name text, method text, severity text,
          enabled integer default 1, data text);
        create table if not exists signals(id text primary key, rule_id text, ts integer, severity text,
          status text default 'open', data text);
        create table if not exists cases(id text primary key, title text, status text default 'open',
          priority text default 'medium', created_at integer, updated_at integer, data text);
        create table if not exists case_links(case_id text, signal_id text);
        create table if not exists notes(id integer primary key autoincrement, case_id text, ts integer,
          author text, text text);
        create table if not exists incidents(id text primary key, title text, status text default 'declared',
          severity text default 'high', created_at integer, data text);
        create table if not exists notebooks(id text primary key, title text, content text,
          created_at integer, updated_at integer);
        create table if not exists monitors(id text primary key, name text, enabled integer default 1, data text);
        create table if not exists notifications(id text primary key, name text, data text);
        create table if not exists suppressions(id text primary key, name text, enabled integer default 1, data text);
        create table if not exists views(id text primary key, name text, kind text, data text);
        create table if not exists pipelines(id text primary key, name text, enabled integer default 1, data text);
        create table if not exists iocs(id text primary key, indicator text, type text, category text,
          intention text, source text);
        create table if not exists entities(id text primary key, name text, type text, risk integer default 0, data text);
        create table if not exists audit(id integer primary key autoincrement, ts integer, actor text,
          action text, resource text, status text, method text, notable integer default 0, diff text);
        create table if not exists state(k text primary key, v text);
        create table if not exists archives(id integer primary key autoincrement, log_id integer, ts integer,
          tier text, data text);
        create table if not exists integrations(id text primary key, kind text, name text, status text,
          detail text, last_check integer);
        """)
        self.db.commit()

    def _seed(self) -> None:
        if self.one("select count(*) as n from rules")["n"] == 0:
            for r in DEFAULT_RULES:
                data = {**r, "version": 1, "created_at": now_ms()}
                self.x("insert into rules(id,name,method,severity,enabled,data) values(?,?,?,?,1,?)",
                       (r["id"], r["name"], r["method"], r["severity"], jd(data)))
        if self.one("select count(*) as n from iocs")["n"] == 0:
            for indicator, kind, category, intention, source in DEFAULT_IOCS:
                self.x("insert into iocs values(?,?,?,?,?,?)",
                       (indicator, indicator, kind, category, intention, source))
        if self.one("select count(*) as n from pipelines")["n"] == 0:
            self.x("insert into pipelines values(?,?,1,?)", ("pipeline-default", "Default normalization", jd({
                "filter_query": "*", "version": 1,
                "processors": ["timestamp-remapper", "status-remapper", "categorizer", "geoip", "ocsf-normalizer"]})))
        for name, kind in (("upstream-http", "upstream"), ("workbuddy-mcp", "mcp"), ("gmail", "gmail")):
            self.x("insert or ignore into integrations(id,kind,name,status,detail,last_check) values(?,?,?,?,?,?)",
                   (name, kind, name, "not_checked", "{}", now_ms()))
        if self.one("select count(*) as n from notebooks")["n"] == 0:
            self.x("insert into notebooks values(?,?,?,?,?)", ("notebook-triage", "Triage notebook",
                   "Investigation notes: correlate signals, check entity risk, then attach evidence to a case.",
                   now_ms(), now_ms()))
        if self.one("select count(*) as n from logs")["n"] == 0:
            self._seed_logs()

    def _seed_logs(self) -> None:
        """Deterministic starter telemetry from the repository's own generated events."""
        source_file = ROOT / "data" / "events.jsonl"
        raw = []
        if source_file.exists():
            for line in source_file.read_text(encoding="utf-8").splitlines()[:300]:
                try:
                    raw.append(json.loads(line))
                except ValueError:
                    continue
        if not raw:
            actions = ["login", "failed", "executable-download", "dns-query", "egress-burst"]
            services = ["auth", "auth", "endpoint", "dns", "egress"]
            for i in range(120):
                s = services[i % len(services)]
                raw.append({"uid": f"seed-{i:04d}", "generated_at": datetime.now(timezone.utc).isoformat(),
                            "connector": ["elastic", "splunk", "wazuh"][i % 3],
                            "action": actions[i % len(actions)], "scenario": "baseline",
                            "verdict": "false_positive" if i % 3 == 0 else "true_positive",
                            "message": f"{actions[i % len(actions)]} on host-{i % 9}",
                            "user": f"user{i % 7}", "host": f"host-{i % 9}",
                            "src_ip": ["203.0.113.77", "198.51.100.42", "10.20.4.8"][i % 3],
                            "country": ["CN", "US", "DE"][i % 3], "lat": 20 + i % 20, "lon": 10 + i % 30,
                            "bytes": 1000 + (i * 137) % 90000})
        logs = []
        for i, item in enumerate(raw[:300]):
            doc = item.get("event", item)
            logs.append({
                "ts": now_ms() - (len(raw) - i) * 60000,
                "uid": item.get("uid") or f"seed-{i:04d}",
                "source": item.get("connector") or item.get("source") or "elastic",
                "service": item.get("service") or self._guess_service(item),
                "host": item.get("host") or (doc.get("host", {}).get("name") if isinstance(doc, dict) else "") or f"host-{i % 9}",
                "status": "failed" if "fail" in str(item.get("action", "")).lower() else "ok",
                "user": item.get("user") or f"user{i % 7}",
                "message": item.get("message") or str(doc.get("message", "generated security event")),
                "attributes": {k: v for k, v in item.items()
                               if isinstance(v, (str, int, float, bool, type(None)))},
            })
        self.ingest(logs, source="seed", quiet=True)

    @staticmethod
    def _guess_service(item: dict) -> str:
        text = str(item.get("action", "")) + str(item.get("scenario", ""))
        if "login" in text or "auth" in text or "fail" in text:
            return "auth"
        if "egress" in text or "download" in text:
            return "egress"
        return "endpoint"

    # ---------- query language / facets ----------
    @staticmethod
    def field(log: dict, name: str):
        name = name.lstrip("@")
        attrs = log.get("attributes") or {}
        if name in log:
            return log.get(name)
        for key in (name, name.replace(".", "_")):
            if key in attrs:
                return attrs[key]
        parts = name.split(".")
        cur = attrs
        for p in parts:
            if isinstance(cur, dict) and p in cur:
                cur = cur[p]
            else:
                return None
        return cur

    def match(self, log: dict, query: str) -> bool:
        query = (query or "").strip()
        if not query or query == "*":
            return True
        tokens = re.findall(r'-?[\w@.]+:\[[^\]]+\]|-?"[^"]+"|-?[\w@.]+:\S+|-?\S+', query)
        use_or = " OR " in query
        results = []
        for tok in tokens:
            if tok in ("AND", "OR"):
                continue
            neg = tok.startswith("-")
            t = tok[1:] if neg else tok
            if ":" in t and not t.startswith('"'):
                key, val = t.split(":", 1)
                actual = self.field(log, key)
                if val.startswith("[") and val.endswith("]"):
                    parts = val[1:-1].split(" TO ")
                    try:
                        hit = float(parts[0]) <= float(actual) <= float(parts[1])
                    except (TypeError, ValueError):
                        hit = str(parts[0]) <= str(actual) <= str(parts[1])
                elif val == "*":
                    hit = actual not in (None, "")
                else:
                    hit = val.lower() in str(actual or "").lower()
            else:
                phrase = t.strip('"').lower()
                haystack = (str(log.get("message", "")) + " " + jd(log.get("attributes") or {})).lower()
                hit = phrase in haystack
            results.append(not hit if neg else hit)
        return any(results) if use_or else all(results)

    def search(self, query="", limit=200, from_ts=0, to_ts=None, tier=None, actor="system") -> dict:
        limit = max(1, min(2000, int(limit or 200)))
        to_ts = int(to_ts or now_ms() + 1)
        restriction = self.cfg.get("restriction_query", "")
        rows = self.q("select * from logs where ts>=? and ts<=? order by ts desc limit 10000", (int(from_ts or 0), to_ts))
        items = [self._log(r) for r in rows]
        items = [x for x in items if self.match(x, query) and self.match(x, restriction)
                 and (not tier or x["tier"] == tier)]
        return {"items": items[:limit], "total": len(items)}

    def _log(self, row: dict) -> dict:
        return {**row, "attributes": jl(row.get("attributes"), {}), "facets": jl(row.get("facets"), {}),
                "threat_intel": jl(row.get("threat_intel"), None), "ocsf": jl(row.get("ocsf"), {})}

    def facets(self) -> dict:
        dims, measures = Counter(), Counter()
        kinds = defaultdict(set)
        for r in self.q("select attributes from logs limit 2000"):
            for k, v in (jl(r["attributes"], {}) or {}).items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    measures[k] += 1
                    kinds[k].add("measure")
                else:
                    dims[k] += 1
                    kinds[k].add("dimension")
        return {"dimensions": [{"name": k, "count": v, "kind": "dimension"} for k, v in dims.most_common(40)],
                "measures": [{"name": k, "count": v, "kind": "measure"} for k, v in measures.most_common(20)],
                "built_in": ["source", "service", "host", "status", "user", "tier"]}

    def analytics(self, query="", group_by="service", measure="count") -> dict:
        items = self.search(query, limit=2000)["items"]
        groups = defaultdict(list)
        for log in items:
            groups[str(self.field(log, group_by) or "unknown")].append(log)
        out = []
        for label, logs in groups.items():
            if measure == "count":
                value = len(logs)
            else:
                vals = [float(self.field(x, measure) or 0) for x in logs]
                value = round(sum(vals) / len(vals), 2) if vals else 0
            out.append({"label": label, "value": value, "count": len(logs)})
        return {"items": sorted(out, key=lambda x: -x["value"])[:30], "group_by": group_by, "measure": measure}

    def patterns(self, query="") -> dict:
        items = self.search(query, limit=2000)["items"]
        counts = Counter()
        for log in items:
            template = re.sub(r"[0-9a-fA-F]{6,}|\d+|[A-Za-z0-9._-]+@\S+", "<TOKEN>", str(log.get("message", "")))
            counts[template.strip() or "<empty>"] += 1
        return {"items": [{"pattern": k, "count": v} for k, v in counts.most_common(15)]}

    # ---------- ingest / pipelines / enrichment ----------
    def apply_pipeline(self, log: dict, pipeline: dict | None = None) -> tuple[dict, str]:
        log = dict(log)
        attrs = dict(log.get("attributes") or {})
        log["ts"] = int(log.get("ts") or now_ms())
        log["uid"] = str(log.get("uid") or f"evt-{log['ts']}-{len(attrs)}-{hash(jd(attrs)) & 0xffffff}")
        log["message"] = str(log.get("message") or attrs.get("message") or "")
        log["service"] = str(log.get("service") or attrs.get("service") or "unknown")
        log["host"] = str(log.get("host") or attrs.get("host") or "unknown")
        log["status"] = str(log.get("status") or attrs.get("status") or "info")
        log["user"] = str(log.get("user") or attrs.get("user") or "")
        log["source"] = str(log.get("source") or "api")
        used = (pipeline or {}).get("name", "default-normalization")
        processors = (pipeline or {}).get("processors") or []
        if "categorizer" in processors:
            attrs["category"] = "authentication" if log["service"] == "auth" else (
                "network" if log["service"] in ("egress", "dns") else "endpoint")
        if "geoip" in processors:
            attrs.setdefault("country", {"203.0.113.77": "CN", "198.51.100.42": "US", "10.20.4.8": "DE"}.get(
                str(attrs.get("src_ip", "")), "unknown"))
        if "ocsf-normalizer" in processors:
            log["ocsf"] = {"class_uid": 4001 if log["service"] == "auth" else 4002,
                           "category_uid": 4, "activity_name": attrs.get("action", "unknown"),
                           "actor": {"user": {"name": log["user"]}}, "src_endpoint": {"ip": attrs.get("src_ip")},
                           "time": log["ts"], "severity": log["status"]}
        else:
            log["ocsf"] = {}
        fac = {k: v for k, v in attrs.items() if isinstance(v, (str, int, float, bool))}
        log["attributes"] = attrs
        log["facets"] = fac
        log["threat_intel"] = self.enrich(log)
        log["tier"] = log.get("tier") or "standard"
        log["pipeline"] = used
        return log, used

    def enrich(self, log: dict):
        text = str(log.get("message", "")) + " " + jd(log.get("attributes") or {})
        hits = []
        for ioc in self.q("select * from iocs"):
            if ioc["indicator"] and ioc["indicator"] in text:
                hits.append({"indicator": ioc["indicator"], "category": ioc["category"],
                             "intention": ioc["intention"], "source": ioc["source"]})
        return {"indicators_matched": [h["indicator"] for h in hits], "results": hits} if hits else None

    def ingest(self, raw, source="api", quiet=False) -> dict:
        incoming = raw if isinstance(raw, list) else raw.get("logs", [])
        pipelines = [dict(r, **{"data": jl(r["data"], {})}) for r in self.q("select * from pipelines where enabled=1")]
        accepted, skipped = 0, 0
        seen = []
        for item in incoming:
            if not isinstance(item, dict):
                skipped += 1
                continue
            if self._suppressed(item):
                skipped += 1
                continue
            pipeline = next((p["data"] for p in pipelines
                             if p["data"].get("filter_query", "*") in ("*", "") or self.match(item, p["data"]["filter_query"])), None)
            log, used = self.apply_pipeline({**item, "source": item.get("source") or source}, pipeline)
            try:
                self.x("""insert into logs(ts,uid,source,service,host,status,user,message,tier,attributes,
                       facets,threat_intel,ocsf,pipeline) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (log["ts"], log["uid"], log["source"], log["service"], log["host"], log["status"],
                        log["user"], log["message"], log["tier"], jd(log["attributes"]), jd(log["facets"]),
                        jd(log["threat_intel"]), jd(log["ocsf"]), used))
            except sqlite3.IntegrityError:
                skipped += 1
                continue
            accepted += 1
            seen.append(log)
            self._publish(log)
        if not quiet:
            if accepted:
                self.evaluate_rules()
                self.evaluate_monitors()
            self.audit("system", "logs.ingest", f"{accepted} logs", "ok", method="INGEST",
                       diff={"accepted": accepted, "skipped": skipped})
        return {"accepted": accepted, "skipped": skipped, "source": source, "live": seen[:10]}

    def _suppressed(self, item: dict) -> bool:
        for row in self.q("select data from suppressions where enabled=1"):
            q = (jl(row["data"], {}) or {}).get("query", "")
            if q and self.match(item, q):
                return True
        return False

    def _publish(self, log: dict) -> None:
        for q in list(self.listeners):
            try:
                q.put_nowait(log)
            except queue.Full:
                pass

    def subscribe(self):
        q = queue.Queue(maxsize=200)
        self.listeners.append(q)
        return q

    def unsubscribe(self, q) -> None:
        if q in self.listeners:
            self.listeners.remove(q)

    # ---------- detection rules / signals ----------
    def rules(self) -> list[dict]:
        return [{**r, **jl(r["data"], {}), "enabled": bool(r["enabled"])} for r in self.q("select * from rules order by id")]

    def save_rule(self, data: dict, actor="admin") -> dict:
        rid = data.get("id") or f"rule-{int(time.time() * 1000)}"
        old = self.one("select * from rules where id=?", (rid,))
        merged = {**jl(old["data"], {}), **data} if old else {**data}
        merged.setdefault("method", "threshold")
        merged.setdefault("severity", "medium")
        merged.setdefault("query", "*")
        merged.setdefault("enabled", True)
        merged["version"] = (merged.get("version") or 0) + 1
        merged["updated_at"] = now_ms()
        merged.setdefault("created_at", now_ms())
        enabled = 1 if data.get("enabled", True) else 0
        if old:
            self.x("update rules set name=?,method=?,severity=?,enabled=?,data=? where id=?",
                   (merged.get("name", rid), merged["method"], merged["severity"], enabled, jd(merged), rid))
        else:
            self.x("insert into rules values(?,?,?,?,?,?)",
                   (rid, merged.get("name", rid), merged["method"], merged["severity"], enabled, jd(merged)))
        self.audit(actor, "rule.upsert" if old else "rule.create", rid, "ok", notable=True,
                   diff={"before": jl(old["data"], {}) if old else None, "after": merged})
        return merged

    def delete_rule(self, rid: str, actor="admin") -> bool:
        exists = self.one("select id from rules where id=?", (rid,))
        if exists:
            self.x("delete from rules where id=?", (rid,))
            self.audit(actor, "rule.delete", rid, "ok", notable=True)
        return bool(exists)

    def validate_rule(self, data: dict) -> dict:
        errors = []
        if not data.get("name"):
            errors.append("name is required")
        if data.get("method") not in ("threshold", "new_value", "anomaly", "content_anomaly",
                                      "impossible_travel", "third_party"):
            errors.append("unknown detection method")
        try:
            float(data.get("threshold", 1))
            int(data.get("window_s", 600))
        except (TypeError, ValueError):
            errors.append("threshold and window_s must be numeric")
        return {"valid": not errors, "errors": errors, "lint": "rule conforms to detection-as-code schema"}

    def _candidates(self, rule: dict, window_ms: int, logs: list[dict]) -> dict:
        groups = defaultdict(list)
        key = rule.get("group_by") or "host"
        cutoff = now_ms() - window_ms
        for log in logs:
            if log["ts"] >= cutoff and self.match(log, rule.get("query", "*")):
                groups[str(self.field(log, key) or "unknown")].append(log)
        return groups

    def evaluate_rules(self, only: str | None = None, historical=False) -> dict:
        logs = [self._log(r) for r in self.q("select * from logs order by ts desc limit 5000")]
        fired = []
        rules = [r for r in self.rules() if r["enabled"] and (not only or r["id"] == only)]
        for rule in rules:
            window_ms = int(rule.get("window_s", 600)) * 1000
            groups = self._candidates(rule, window_ms, logs)
            state_key = f"rule-state:{rule['id']}"
            learned = self.state(state_key, {"seen": {}, "baselines": {}})
            for group, items in groups.items():
                reason = None
                method = rule["method"]
                threshold = float(rule.get("threshold", 3))
                if method == "threshold":
                    if len(items) >= threshold:
                        reason = f"{len(items)} matching events >= threshold {threshold:g}"
                elif method == "third_party":
                    if items:
                        reason = f"{len(items)} forwarded third-party alerts"
                elif method == "new_value":
                    field = rule.get("learn_field", "country")
                    values = {str(self.field(x, field)) for x in items}
                    known = set(learned["seen"].get(group, []))
                    fresh = values - known - {"None", "unknown", ""}
                    if fresh:
                        reason = f"first-seen {field}: {', '.join(sorted(fresh))}"
                    learned["seen"][group] = sorted(known | values)
                elif method == "anomaly":
                    counts = Counter(int(x["ts"] // 60000) for x in items)
                    vals = list(counts.values()) or [0]
                    mean = sum(vals) / len(vals)
                    std = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals)) or 1
                    latest = max(vals)
                    if latest > mean + threshold * std and len(vals) > 2:
                        reason = f"volume {latest} exceeds dynamic baseline {mean:.1f}±{std:.1f}"
                    learned["baselines"][group] = {"mean": mean, "std": std}
                elif method == "content_anomaly":
                    messages = [re.sub(r"\d+", "", str(x.get("message", ""))) for x in items]
                    toks = [set(re.findall(r"[a-z]{3,}", m.lower())) for m in messages if m]
                    if len(toks) > 3:
                        centroid = Counter(t for s in toks for t in s)
                        common = {t for t, n in centroid.items() if n > len(toks) / 2}
                        outlier = next((m for m, s in zip(messages, toks)
                                        if common and len(s & common) / max(1, len(s)) < threshold), None)
                        if outlier:
                            reason = f"content outlier: {outlier[:80]}"
                elif method == "impossible_travel":
                    ordered = sorted(items, key=lambda x: x["ts"])
                    for a, b in zip(ordered, ordered[1:]):
                        try:
                            lat1, lon1 = float(self.field(a, "lat")), float(self.field(a, "lon"))
                            lat2, lon2 = float(self.field(b, "lat")), float(self.field(b, "lon"))
                            km = 111 * math.hypot(lat1 - lat2, (lon1 - lon2) * math.cos(math.radians(lat1)))
                            hours = max((b["ts"] - a["ts"]) / 3600000, 0.01)
                            if km / hours > threshold:
                                reason = f"{km:.0f} km in {hours:.2f} h exceeds {threshold:g} km/h"
                                break
                        except (TypeError, ValueError):
                            continue
                if reason and not self._rule_suppressed(rule, items):
                    sid = f"sig-{rule['id']}-{group}-{now_ms() // (window_ms or 1)}"
                    if self.one("select id from signals where id=?", (sid,)):
                        continue
                    data = {"title": rule["name"], "detail": reason, "group": group,
                            "log_uids": [x["uid"] for x in items[:20]], "assignee": None,
                            "archive_reason": None, "playbook": rule.get("playbook", ""),
                            "mitre_tactic": rule.get("mitre_tactic"), "mitre_technique": rule.get("mitre_technique"),
                            "created_at": now_ms(), "archived_at": None, "historical": historical}
                    self.x("insert into signals(id,rule_id,ts,severity,status,data) values(?,?,?,?,?,?)",
                           (sid, rule["id"], now_ms(), rule.get("severity", "medium"), "open", jd(data)))
                    fired.append({"id": sid, "rule": rule["id"], "group": group, "reason": reason})
                    self.dispatch(rule.get("severity", "medium"), rule["name"], reason)
                    self._entity_risk(group, rule.get("severity", "medium"))
            self.set_state(state_key, learned)
        if fired:
            self.audit("detection-engine", "signals.create", f"{len(fired)} signals", "ok",
                       diff={"signals": fired})
        return {"evaluated": len(rules), "fired": fired, "historical": historical}

    def _rule_suppressed(self, rule: dict, logs: list[dict]) -> bool:
        q = rule.get("suppression") or ""
        return bool(q) and any(self.match(x, q) for x in logs)

    def signals(self, status=None, severity=None, limit=500) -> list[dict]:
        clauses, args = [], []
        if status:
            clauses.append("status=?"); args.append(status)
        if severity:
            clauses.append("severity=?"); args.append(severity)
        where = " where " + " and ".join(clauses) if clauses else ""
        return [{**r, **jl(r["data"], {})} for r in
                self.q(f"select * from signals{where} order by ts desc limit ?", (*args, int(limit)))]

    def triage(self, sid: str, data: dict, actor="analyst") -> dict | None:
        row = self.one("select * from signals where id=?", (sid,))
        if not row:
            return None
        payload = jl(row["data"], {})
        status = data.get("status", row["status"])
        if status not in ("open", "under_review", "archived"):
            status = row["status"]
        payload.update({k: v for k, v in data.items() if k in ("assignee", "archive_reason")})
        if status == "archived" and not payload.get("archive_reason"):
            payload["archive_reason"] = "True Positive: Malicious"
        if status == "archived":
            payload["archived_at"] = now_ms()
        self.x("update signals set status=?,data=? where id=?", (status, jd(payload), sid))
        self.audit(actor, "signal.triage", sid, status, notable=status == "archived", diff=data)
        return {**self.one("select * from signals where id=?", (sid,)), **payload}

    def signal_stats(self) -> dict:
        rows = self.signals(limit=5000)
        archived = [x for x in rows if x["status"] == "archived"]
        fp = sum(1 for x in archived if "False Positive" in str(x.get("archive_reason", "")))
        mttd = [max(0, (x["ts"] - (self.one("select ts from logs where uid=?", (x["log_uids"][0],)) or {"ts": x["ts"]})["ts"]) / 60000)
                for x in rows if x.get("log_uids")]
        mttr = [(x["archived_at"] - x["ts"]) / 60000 for x in archived if x.get("archived_at")]
        return {"total": len(rows), "open": sum(1 for x in rows if x["status"] == "open"),
                "under_review": sum(1 for x in rows if x["status"] == "under_review"),
                "archived": len(archived), "false_positive_rate": round(fp / len(archived), 3) if archived else 0.0,
                "mttd_minutes": round(sum(mttd) / len(mttd), 2) if mttd else 0,
                "mttr_minutes": round(sum(mttr) / len(mttr), 2) if mttr else 0,
                "by_severity": dict(Counter(x["severity"] for x in rows)),
                "by_rule": [{"rule": k, "count": v, "fp_rate": round(
                    sum(1 for x in archived if x["rule_id"] == k and "False Positive" in str(x.get("archive_reason", ""))) / max(1, v), 3)}
                    for k, v in Counter(x["rule_id"] for x in rows).most_common(10)]}

    # ---------- cases / incidents / notebooks ----------
    def cases(self) -> list[dict]:
        out = []
        for r in self.q("select * from cases order by created_at desc"):
            links = [x["signal_id"] for x in self.q("select signal_id from case_links where case_id=?", (r["id"],))]
            notes = self.q("select * from notes where case_id=? order by ts", (r["id"],))
            out.append({**r, **jl(r["data"], {}), "signals": links, "notes": notes})
        return out

    def case(self, cid: str):
        return next((c for c in self.cases() if c["id"] == cid), None)

    def create_case(self, data: dict, actor="analyst") -> dict:
        cid = data.get("id") or f"case-{now_ms()}"
        payload = {"description": data.get("description", ""), "project": data.get("project", "SOC"),
                   "assignee": data.get("assignee") or actor, "created_by": actor}
        self.x("insert into cases values(?,?,?,?,?,?,?)",
               (cid, data.get("title", f"Case {cid}"), data.get("status", "open"),
                data.get("priority", "medium"), now_ms(), now_ms(), jd(payload)))
        for sid in data.get("signal_ids", []):
            self.x("insert into case_links values(?,?)", (cid, sid))
            self.triage(sid, {"status": "under_review", "assignee": payload["assignee"]}, actor)
        self.audit(actor, "case.create", cid, "ok", notable=True, diff=data)
        return self.case(cid)

    def link_signal(self, cid: str, sid: str, remove=False, actor="analyst") -> dict:
        if remove:
            self.x("delete from case_links where case_id=? and signal_id=?", (cid, sid))
        else:
            self.x("insert into case_links values(?,?)", (cid, sid))
        self.audit(actor, "case.link_signal" if not remove else "case.unlink_signal", cid, "ok", diff={"signal_id": sid})
        return self.case(cid) or {"error": "case not found"}

    def add_note(self, cid: str, text: str, actor="analyst") -> dict:
        self.x("insert into notes(case_id,ts,author,text) values(?,?,?,?)", (cid, now_ms(), actor, text))
        self.x("update cases set updated_at=? where id=?", (now_ms(), cid))
        self.audit(actor, "case.note", cid, "ok", diff={"text": text[:120]})
        return self.case(cid) or {"error": "case not found"}

    def declare_incident(self, data: dict, cid=None, actor="analyst") -> dict:
        iid = data.get("id") or f"inc-{now_ms()}"
        payload = {"commander": data.get("commander") or actor, "case_id": cid,
                   "description": data.get("description", ""), "timeline": [{"ts": now_ms(), "text": "Incident declared"}],
                   "created_by": actor}
        self.x("insert into incidents values(?,?,?,?,?,?)",
               (iid, data.get("title") or f"Incident {iid}", "declared", data.get("severity", "high"), now_ms(), jd(payload)))
        if cid:
            self.x("update cases set status='incident' where id=?", (cid,))
        self.audit(actor, "incident.declare", iid, "ok", notable=True, diff=data)
        return {**self.one("select * from incidents where id=?", (iid,)), **payload}

    def incidents(self) -> list[dict]:
        return [{**r, **jl(r["data"], {})} for r in self.q("select * from incidents order by created_at desc")]

    def update_incident(self, iid: str, data: dict, actor="analyst") -> dict | None:
        row = self.one("select * from incidents where id=?", (iid,))
        if not row:
            return None
        payload = jl(row["data"], {})
        payload.setdefault("timeline", []).append({"ts": now_ms(), "text": f"status -> {data.get('status', row['status'])}"})
        self.x("update incidents set status=?,severity=?,data=? where id=?",
               (data.get("status", row["status"]), data.get("severity", row["severity"]), jd(payload), iid))
        self.audit(actor, "incident.update", iid, "ok", notable=True, diff=data)
        return {**self.one("select * from incidents where id=?", (iid,)), **payload}

    def notebooks(self) -> list[dict]:
        return self.q("select * from notebooks order by updated_at desc")

    def save_notebook(self, data: dict, actor="analyst") -> dict:
        nid = data.get("id") or f"nb-{now_ms()}"
        old = self.one("select * from notebooks where id=?", (nid,))
        if old:
            self.x("update notebooks set title=?,content=?,updated_at=? where id=?",
                   (data.get("title", old["title"]), data.get("content", old["content"]), now_ms(), nid))
        else:
            self.x("insert into notebooks values(?,?,?,?,?)",
                   (nid, data.get("title", "New notebook"), data.get("content", ""), now_ms(), now_ms()))
        self.audit(actor, "notebook.save", nid, "ok", diff={"before": old["content"] if old else None})
        return self.one("select * from notebooks where id=?", (nid,))

    # ---------- monitors / notifications / suppressions / views ----------
    def monitors(self) -> list[dict]:
        return [{**r, **jl(r["data"], {}), "enabled": bool(r["enabled"])} for r in self.q("select * from monitors")]

    def save_monitor(self, data: dict, actor="analyst") -> dict:
        mid = data.get("id") or f"mon-{now_ms()}"
        old = self.one("select * from monitors where id=?", (mid,))
        payload = {**(jl(old["data"], {}) if old else {}), **data, "updated_at": now_ms()}
        if old:
            self.x("update monitors set name=?,enabled=?,data=? where id=?",
                   (payload.get("name", mid), 1 if data.get("enabled", True) else 0, jd(payload), mid))
        else:
            self.x("insert into monitors values(?,?,?,?)",
                   (mid, payload.get("name", mid), 1, jd(payload)))
        self.audit(actor, "monitor.save", mid, "ok", notable=True, diff=data)
        return payload

    def evaluate_monitors(self) -> list[dict]:
        fired = []
        for m in self.monitors():
            if not m["enabled"] or (m.get("downtime_until") or 0) > now_ms():
                continue
            matches = self.search(m.get("query", "*"), limit=1000)["items"]
            if len(matches) >= int(m.get("threshold", 10)):
                self.x("update monitors set data=? where id=?", (jd({**m, "last_triggered": now_ms()}), m["id"]))
                fired.append({"id": m["id"], "name": m["name"], "matches": len(matches)})
                self.dispatch(m.get("severity", "medium"), f"Monitor: {m['name']}", f"{len(matches)} matching logs")
        return fired

    def downtime(self, mid: str, minutes=60, actor="analyst") -> dict:
        self.save_monitor({"id": mid, "downtime_until": now_ms() + int(minutes) * 60000}, actor)
        return {"id": mid, "downtime_minutes": minutes}

    def notifications(self) -> list[dict]:
        return [{"id": r["id"], "name": r["name"], **jl(r["data"], {})} for r in self.q("select * from notifications")]

    def save_notification(self, data: dict, actor="admin") -> dict:
        nid = data.get("id") or f"notify-{now_ms()}"
        self.x("insert into notifications values(?,?,?) on conflict(id) do update set name=excluded.name,data=excluded.data",
               (nid, data.get("name", "Notification rule"), jd(data)))
        self.audit(actor, "notification.save", nid, "ok", notable=True, diff=data)
        return {"id": nid, **data}

    def dispatch(self, severity: str, title: str, detail: str) -> list[dict]:
        sent = []
        for n in self.notifications():
            if n.get("severity") and n["severity"] != severity:
                continue
            if n.get("enabled") is False:
                continue
            sent.append({"rule": n["name"], "channel": n.get("channel", "audit"), "target": n.get("target", "")})
            self.audit("notification", "notification.dispatch", n["name"], severity, diff={"title": title, "detail": detail})
        return sent

    def suppressions(self) -> list[dict]:
        return [{"id": r["id"], "name": r["name"], "enabled": bool(r["enabled"]), **jl(r["data"], {})}
                for r in self.q("select * from suppressions")]

    def save_suppression(self, data: dict, actor="admin") -> dict:
        sid = data.get("id") or f"sup-{now_ms()}"
        self.x("insert into suppressions values(?,?,?,?) on conflict(id) do update set name=excluded.name,enabled=excluded.enabled,data=excluded.data",
               (sid, data.get("name", "Suppression"), 1 if data.get("enabled", True) else 0, jd(data)))
        self.audit(actor, "suppression.save", sid, "ok", notable=True, diff=data)
        return {"id": sid, **data}

    def views(self, kind=None) -> list[dict]:
        rows = self.q("select * from views" + (" where kind=?" if kind else ""), (kind,) if kind else ())
        return [{"id": r["id"], "name": r["name"], "kind": r["kind"], **jl(r["data"], {})} for r in rows]

    def save_view(self, data: dict, actor="analyst") -> dict:
        vid = data.get("id") or f"view-{now_ms()}"
        self.x("insert into views values(?,?,?,?) on conflict(id) do update set name=excluded.name,kind=excluded.kind,data=excluded.data",
               (vid, data.get("name", "Saved view"), data.get("kind", "logs"), jd(data)))
        self.audit(actor, "view.save", vid, "ok", diff=data)
        return {"id": vid, **data}

    # ---------- pipelines / retention ----------
    def pipelines(self) -> list[dict]:
        return [{"id": r["id"], "name": r["name"], "enabled": bool(r["enabled"]), **jl(r["data"], {})}
                for r in self.q("select * from pipelines")]

    def save_pipeline(self, data: dict, actor="admin") -> dict:
        pid = data.get("id") or f"pipeline-{now_ms()}"
        old = self.one("select * from pipelines where id=?", (pid,))
        payload = {**(jl(old["data"], {}) if old else {}), **data}
        payload["version"] = (payload.get("version") or 0) + 1
        payload.setdefault("processors", [])
        payload.setdefault("filter_query", "*")
        self.x("insert into pipelines values(?,?,?,?) on conflict(id) do update set name=excluded.name,enabled=excluded.enabled,data=excluded.data",
               (pid, payload.get("name", pid), 1 if data.get("enabled", True) else 0, jd(payload)))
        self.audit(actor, "pipeline.save", pid, "ok", notable=True, diff=data)
        return {"id": pid, **payload}

    def simulate_pipeline(self, pid: str, sample: dict) -> dict:
        row = self.one("select * from pipelines where id=?", (pid,))
        if not row:
            return {"error": "pipeline not found"}
        before = dict(sample)
        after, used = self.apply_pipeline(sample, jl(row["data"], {}))
        return {"before": before, "after": {k: after[k] for k in
                ("uid", "source", "service", "host", "status", "message", "attributes", "facets", "ocsf", "threat_intel")},
                "pipeline": row["name"], "processors": jl(row["data"], {}).get("processors", [])}

    def archive_logs(self, before_ts=None, tier="flex") -> dict:
        cutoff = int(before_ts or now_ms() - 3600000)
        rows = self.q("select * from logs where ts<? and tier='standard'", (cutoff,))
        for r in rows:
            self.x("insert into archives(log_id,ts,tier,data) values(?,?,?,?)", (r["id"], now_ms(), tier, jd(dict(r))))
            self.x("update logs set tier=? where id=?", (tier, r["id"]))
        self.audit("system", "logs.archive", tier, "ok", diff={"archived": len(rows), "before_ts": cutoff})
        return {"archived": len(rows), "tier": tier}

    def rehydrate(self, tier="flex") -> dict:
        rows = self.q("select * from archives where tier=?", (tier,))
        for r in rows:
            self.x("update logs set tier='standard' where id=?", (jl(r["data"], {})["id"],))
            self.x("delete from archives where id=?", (r["id"],))
        self.audit("system", "logs.rehydrate", tier, "ok", diff={"rehydrated": len(rows)})
        return {"rehydrated": len(rows), "tier": tier}

    # ---------- threat intel / entities / MITRE ----------
    def iocs(self) -> list[dict]:
        return self.q("select * from iocs")

    def save_ioc(self, data: dict, actor="analyst") -> dict:
        iid = data.get("id") or data.get("indicator") or f"ioc-{now_ms()}"
        self.x("insert into iocs values(?,?,?,?,?,?) on conflict(id) do update set indicator=excluded.indicator,type=excluded.type,category=excluded.category,intention=excluded.intention,source=excluded.source",
               (iid, data.get("indicator", iid), data.get("type", "ip"), data.get("category", "scanner"),
                data.get("intention", "suspicious"), data.get("source", "manual")))
        self.audit(actor, "threatintel.ioc", iid, "ok", notable=True, diff=data)
        return {"id": iid, **data}

    def delete_ioc(self, iid: str, actor="analyst") -> bool:
        exists = self.one("select id from iocs where id=?", (iid,))
        if exists:
            self.x("delete from iocs where id=?", (iid,))
            self.audit(actor, "threatintel.delete", iid, "ok", notable=True)
        return bool(exists)

    def _entity_risk(self, name: str, severity: str) -> None:
        add = {"critical": 40, "high": 25, "medium": 12, "low": 5}.get(severity, 5)
        row = self.one("select * from entities where id=?", (name,))
        risk = min(100, (row["risk"] if row else 0) + add)
        data = jl(row["data"], {}) if row else {}
        data["last_signal_at"] = now_ms()
        self.x("insert into entities values(?,?,?,?,?) on conflict(id) do update set risk=excluded.risk,data=excluded.data",
               (name, name, data.get("type", "user" if name.startswith("user") else "host"), risk, jd(data)))

    def entities(self) -> list[dict]:
        return self.q("select * from entities order by risk desc limit 50")

    def mitre(self) -> dict:
        rules = self.rules()
        matrix = [{"tactic": t, "techniques": {}, "count": 0} for t in TACTICS]
        lookup = {m["tactic"]: m for m in matrix}
        for r in rules:
            tactic = r.get("mitre_tactic")
            if tactic in lookup:
                tech = r.get("mitre_technique") or "unmapped"
                lookup[tactic]["techniques"][tech] = lookup[tactic]["techniques"].get(tech, 0) + 1
                lookup[tactic]["count"] += 1
        return {"matrix": matrix, "rules": len(rules),
                "mapped": sum(1 for r in rules if r.get("mitre_tactic") in lookup),
                "techniques": sorted({r.get("mitre_technique") for r in rules if r.get("mitre_technique")})}

    # ---------- investigation scenario packs ----------
    def _scenario_pack(self, sid=None, strict=False) -> dict:
        """Resolve a pack: explicit id, else the active one, else the first pack."""
        wanted = sid or self.state("active_scenario") or SCENARIOS[0]["id"]
        pack = get_scenario(wanted)
        if pack:
            return pack
        if strict:
            raise ValueError(f"unknown scenario: {wanted}")
        return SCENARIOS[0]

    def scenarios(self) -> dict:
        active = self.state("active_scenario")
        active_pack = get_scenario(active)
        items = []
        for p in SCENARIOS:
            items.append({k: p[k] for k in ("id", "name", "case_type", "theme", "accent", "accent2",
                                            "summary", "entry_point", "severity")})
            items[-1].update({"event_count": len(p["events"]),
                              "stage_count": sum(1 for s in p["kill_chain"] if s["count"]),
                              "asset_count": len(p["architecture"]["assets"]),
                              "malware_count": len(p["malware"]),
                              "impacted_count": len(p["impacted"])})
        return {"scenarios": items, "active": active_pack["id"] if active_pack else None,
                "active_theme": active_pack["theme"] if active_pack else None}

    def scenario_detail(self, sid: str) -> dict:
        pack = self._scenario_pack(sid, strict=True)
        detail = {k: v for k, v in pack.items() if k != "events"}
        detail["event_count"] = len(pack["events"])
        detail["event_sample"] = pack["events"][:5]
        first_uid = pack["events"][0]["uid"]
        return {"scenario": detail,
                "preloaded": bool(self.one("select id from logs where uid=?", (first_uid,)))}

    def preload_scenario(self, sid: str, actor="admin") -> dict:
        pack = self._scenario_pack(sid, strict=True)
        sid = pack["id"]
        before = len(self.signals(limit=5000))
        ingested = self.ingest(pack["events"], source=f"scenario:{sid}")
        for ioc in pack["iocs"]:
            try:
                self.save_ioc(ioc, actor)
            except sqlite3.IntegrityError:
                pass
        case_key = f"scenario-case:{sid}"
        cid = self.state(case_key)
        if not cid:
            cid = f"case-scn-{sid}"
            if not self.case(cid):
                created = self.create_case({
                    "id": cid, "title": f"{pack['name']} investigation", "signal_ids": [],
                    "priority": "critical" if pack["severity"] == "critical" else "high",
                    "description": f"{pack['summary']} Entry point: {pack['entry_point']}. "
                                   f"Root cause: {pack['root_cause']}.",
                }, actor)
                cid = created["id"]
            self.set_state(case_key, cid)
        self.set_state("active_scenario", sid)
        self.set_state("active_theme", pack["theme"])
        signals = max(0, len(self.signals(limit=5000)) - before)
        diff = {"accepted": ingested["accepted"], "skipped": ingested["skipped"],
                "events": len(pack["events"]), "iocs": len(pack["iocs"]),
                "case_id": cid, "theme": pack["theme"], "signals": signals}
        self.audit(actor, "scenario.preload", sid, "ok", method="PRELOAD", diff=diff)
        return {"id": sid, "name": pack["name"], "theme": pack["theme"], "accent": pack["accent"],
                "accepted": ingested["accepted"], "skipped": ingested["skipped"],
                "events": len(pack["events"]), "iocs": len(pack["iocs"]),
                "assets": len(pack["architecture"]["assets"]),
                "impacted": len(pack["impacted"]), "signals": signals,
                "case_id": cid, "active": sid}

    def correlation_radar(self, sid=None) -> dict:
        """Deterministic linkage graph for assets, actors, IPs, techniques, malware and signals."""
        pack = self._scenario_pack(sid)
        events = pack["events"]
        arch = pack["architecture"]
        uids = {e["uid"] for e in events}
        asset_counts = Counter(e["attributes"]["asset"] for e in events)
        technique_counts = Counter(e["attributes"]["technique"] for e in events)
        user_counts = Counter(e["user"] for e in events)
        ip_counts = Counter(e["attributes"]["src_ip"] for e in events)
        nodes = []

        def polar(k, n, radius=0.42):
            angle = 2 * math.pi * k / max(1, n)
            return round(0.5 + radius * math.cos(angle), 3), round(0.5 + radius * math.sin(angle), 3)

        for a in arch["assets"][:14]:
            weight = asset_counts.get(a["id"], 0)
            risk = round(38 + 60 * a["confidence"], 1) if a["infected"] else round(8 + 30 * a["confidence"], 1)
            nodes.append({"id": f"asset:{a['id']}", "label": a["name"], "kind": "asset",
                          "weight": weight, "risk": risk, "infected": bool(a["infected"]),
                          "x": a["x"], "y": a["y"]})
        extra = []
        users = sorted(user_counts, key=lambda u: (-user_counts[u], u))[:5]
        for k, u in enumerate(users):
            x, y = polar(k + 1, 6, 0.36)
            extra.append((f"user:{u}", u, "user", user_counts[u], round(min(100, 22 + 4 * user_counts[u]), 1), x, y))
        src_ips = sorted(ip_counts, key=lambda v: (-ip_counts[v], v))[:5]
        for k, ip in enumerate(src_ips):
            x, y = polar(k + 2, 7, 0.44)
            extra.append((f"ip:{ip}", ip, "ip", ip_counts[ip], round(min(100, 18 + 3 * ip_counts[ip]), 1), x, y))
        techs = sorted(technique_counts, key=lambda t: (-technique_counts[t], t))[:8]
        for k, t in enumerate(techs):
            x, y = polar(k + 3, 9, 0.3)
            extra.append((f"tech:{t}", t, "technique", technique_counts[t],
                          round(min(100, 20 + 4 * technique_counts[t]), 1), x, y))
        for k, m in enumerate(pack["malware"][:3]):
            x, y = polar(k + 4, 5, 0.24)
            extra.append((f"malware:{m['family']}", m["name"], "malware",
                          sum(asset_counts.get(a, 0) for a in m["assets"]),
                          85.0 if m["severity"] == "critical" else 65.0, x, y))
        related = [s for s in self.signals(limit=5000) if set(s.get("log_uids") or []) & uids][:4]
        for k, s in enumerate(related):
            x, y = polar(k + 5, 6, 0.48)
            extra.append((f"signal:{s['id']}", s.get("title", s["id"]), "signal",
                          len(s.get("log_uids") or []),
                          {"critical": 90.0, "high": 72.0, "medium": 50.0, "low": 30.0}.get(s["severity"], 40.0), x, y))
        for nid, label, kind, weight, risk, x, y in extra:
            nodes.append({"id": nid, "label": label, "kind": kind, "weight": weight,
                          "risk": risk, "infected": kind == "malware", "x": x, "y": y})
        nodes = nodes[:40]
        ids = {n["id"] for n in nodes}
        edges = {}

        def add_edge(frm, to, kind, uid="", evidence=None):
            if frm not in ids or to not in ids or frm == to:
                return
            key = (frm, to, kind)
            if key not in edges and len(edges) >= 120:
                return
            edge = edges.setdefault(key, {"from": frm, "to": to, "kind": kind, "weight": 0, "evidence": []})
            edge["weight"] += 1
            for item in ([uid] if uid else []) + list(evidence or []):
                if item and item not in edge["evidence"] and len(edge["evidence"]) < 5:
                    edge["evidence"].append(item)

        def first_uid(asset_id):
            return next((e["uid"] for e in events if e["attributes"]["asset"] == asset_id), "")

        for link in arch["links"]:
            add_edge(f"asset:{link['from']}", f"asset:{link['to']}", link["kind"], first_uid(link["from"]))
        for m in pack["malware"]:
            for aid in m["assets"]:
                add_edge(f"asset:{aid}", f"malware:{m['family']}", "malware", first_uid(aid))
        for s in related:
            hits = [u for u in (s.get("log_uids") or []) if u in uids][:5]
            assets_hit = list(dict.fromkeys(e["attributes"]["asset"] for e in events if e["uid"] in hits))
            for aid in assets_hit:
                add_edge(f"signal:{s['id']}", f"asset:{aid}", "signal", hits[0] if hits else "",
                         evidence=hits)
        for e in events:
            a = e["attributes"]
            base = f"asset:{a['asset']}"
            add_edge(base, f"user:{e['user']}", "actor", e["uid"])
            add_edge(base, f"ip:{a['src_ip']}", "source-ip", e["uid"])
            add_edge(base, f"tech:{a['technique']}", "technique", e["uid"])
        edge_list = list(edges.values())[:120]
        return {"scenario": pack["id"], "nodes": nodes, "edges": edge_list,
                "stats": {"nodes": len(nodes), "edges": len(edge_list),
                          "infected": sum(1 for n in nodes if n["infected"]),
                          "max_risk": max([n["risk"] for n in nodes] or [0])}}

    def architecture(self, sid=None) -> dict:
        pack = self._scenario_pack(sid)
        arch = pack["architecture"]
        return {"scenario": pack["id"], "zones": arch["zones"], "assets": arch["assets"],
                "links": arch["links"], "active": self.state("active_scenario") == pack["id"]}

    def traceback(self, sid=None, asset=None) -> dict:
        pack = self._scenario_pack(sid)
        steps = list(pack["traceback"]["steps"])
        path = list(pack["traceback"]["path"])
        if asset:
            if asset in path:
                prefix = path[:path.index(asset) + 1]
                keep = set(prefix)
                steps = [s for s in steps if s["asset"] in keep]
                path = prefix
            else:
                steps = [s for s in steps if s["asset"] == asset]
                path = [asset] if steps else []
        return {"scenario": pack["id"], "steps": steps, "path": path,
                "entry_point": pack["entry_point"], "root_cause": pack["root_cause"],
                "infected": [dict(i) for i in pack["impacted"]],
                "impacted_count": len(pack["impacted"]), "asset": asset}

    def malware_profiles(self, sid=None) -> dict:
        pack = self._scenario_pack(sid)
        return {"scenario": pack["id"], "profiles": pack["malware"], "count": len(pack["malware"]),
                "note": "Synthetic metadata only; no sample was executed on this host"}

    def kill_chain(self, sid=None) -> dict:
        pack = self._scenario_pack(sid)
        counts = Counter(e["attributes"]["technique"] for e in pack["events"])
        return {"scenario": pack["id"], "stages": pack["kill_chain"],
                "cyber_kill_chain": pack["cyber_kill_chain"], "tactics": list(TACTICS),
                "techniques": sorted(counts), "coverage": {"mapped": sum(1 for s in pack["kill_chain"] if s["count"]),
                                                            "total": len(TACTICS)},
                "technique_counts": dict(sorted(counts.items()))}

    # ---------- audit trail ----------
    def audit(self, actor, action, resource, status="ok", method="API", notable=False, diff=None) -> None:
        self.x("insert into audit(ts,actor,action,resource,status,method,notable,diff) values(?,?,?,?,?,?,?,?)",
               (now_ms(), actor, action, str(resource)[:200], str(status), method, 1 if notable else 0, jd(diff or {})))
        # Audit Trail events themselves are analyzable by the detection engine.
        log = {"ts": now_ms(), "uid": f"audit-{now_ms()}-{hash((actor, action, resource)) & 0xffffff}",
               "source": "audit", "service": "siem-control-plane", "host": "siem", "status": status,
               "user": actor, "message": f"{action} on {resource} by {actor}",
               "attributes": {"actor": actor, "action": action, "resource": str(resource)[:200],
                              "is_notable_event": notable, "method": method}}
        try:
            self.x("""insert into logs(ts,uid,source,service,host,status,user,message,tier,attributes,facets,threat_intel,ocsf,pipeline)
                   values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (log["ts"], log["uid"], log["source"], log["service"], log["host"], log["status"],
                    log["user"], log["message"], "standard", jd(log["attributes"]), jd(log["attributes"]),
                    None, "{}", "audit-normalization"))
        except sqlite3.IntegrityError:
            pass

    def audit_rows(self, actor=None, action=None, limit=500) -> list[dict]:
        clauses, args = [], []
        if actor:
            clauses.append("actor=?"); args.append(actor)
        if action:
            clauses.append("action like ?"); args.append(f"%{action}%")
        where = " where " + " and ".join(clauses) if clauses else ""
        return [{**r, "diff": jl(r["diff"], {}), "notable": bool(r["notable"])}
                for r in self.q(f"select * from audit{where} order by id desc limit ?", (*args, int(limit)))]

    # ---------- overview / dashboards ----------
    def overview(self) -> dict:
        logs = self.q("select ts,severity from logs") if False else self.q("select ts from logs")
        stats = self.signal_stats()
        bucket = 600000
        counts = Counter(int(r["ts"] // bucket) * bucket for r in logs)
        timeseries = [{"bucket": k, "count": v} for k, v in sorted(counts.items())[-24:]]
        enriched = sum(1 for r in self.q("select threat_intel from logs where threat_intel is not null"))
        tiers = dict(Counter(r["tier"] for r in self.q("select tier from logs")))
        return {"kpis": {"logs": len(logs), "signals": stats["total"], "open_cases": sum(1 for c in self.cases() if c["status"] == "open"),
                         "mttd_minutes": stats["mttd_minutes"], "mttr_minutes": stats["mttr_minutes"],
                         "false_positive_rate": stats["false_positive_rate"], "enriched_logs": enriched,
                         "active_rules": sum(1 for r in self.rules() if r["enabled"]),
                         "integrations": len(self.integrations())},
                "timeseries": timeseries, "severity": stats["by_severity"],
                "top_rules": stats["by_rule"], "signal_stats": stats,
                "mitre": self.mitre(), "entities": self.entities()[:8], "tiers": tiers,
                "coverage": {"content_packs": 3 + len(SCENARIOS), "pipelines": len(self.pipelines()),
                             "monitors": len(self.monitors()), "threat_intel_indicators": len(self.iocs()),
                             "integrations": self.integrations()}}

    # ---------- integrations: upstream, WorkBuddy MCP cache, Gmail ----------
    def integrations(self) -> list[dict]:
        return [{**r, "detail": jl(r["detail"], {})} for r in self.q("select * from integrations order by id")]

    def set_integration(self, iid: str, status: str, detail: dict) -> None:
        self.x("update integrations set status=?,detail=?,last_check=? where id=?",
               (status, jd(detail), now_ms(), iid))

    def upstream_poll(self) -> dict:
        url = self.cfg.get("upstream_url", "http://127.0.0.1:49684/")
        detail = {"url": url, "checked_at": now_ms()}
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                body = response.read(65536).decode("utf-8", "replace")
                detail["http_status"] = response.status
                items = []
                for line in body.splitlines():
                    try:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            items.append(item)
                    except ValueError:
                        continue
                if items:
                    ingested = self.ingest(items, source="upstream-http")
                    detail["ingested"] = ingested["accepted"]
                status = "connected" if items else "connected-no-data"
        except Exception as exc:
            detail["http_status"] = getattr(exc, "code", None)
            detail["reason"] = type(exc).__name__
            status = "listening-no-data" if getattr(exc, "code", None) == 404 else "unreachable"
        self.set_integration("upstream-http", status, detail)
        self.audit("connector", "upstream.poll", url, status, method="HTTP", diff=detail)
        return {"status": status, **detail}

    def workbuddy_mcp_servers(self) -> dict:
        path = HOME / ".workbuddy" / "mcp.json"
        servers = []
        if path.exists():
            try:
                cfg = json.loads(path.read_text(encoding="utf-8"))
                for name, spec in (cfg.get("mcpServers") or {}).items():
                    servers.append({"name": name, "type": "url" if spec.get("url") else "stdio",
                                    "command": spec.get("command", ""), "args": spec.get("args", []),
                                    "env_keys": sorted((spec.get("env") or {}).keys())})
            except ValueError:
                pass
        approvals = HOME / ".workbuddy" / "mcp-approvals.json"
        approved = []
        if approvals.exists():
            try:
                approved = ["::".join(k.split("::")[1:]) for k in json.loads(approvals.read_text(encoding="utf-8"))]
            except ValueError:
                pass
        self.set_integration("workbuddy-mcp", "cached" if servers else "none",
                             {"config": str(path), "servers": len(servers), "approved": approved})
        return {"config": str(path), "servers": servers, "approved": approved,
                "note": "Only server names and env key names are read; values are never printed."}

    def gmail_status(self) -> dict:
        cred = Path(str(self.cfg.get("google_oauth_credentials", "~/.workbuddy/secrets/google-oauth-credentials.json"))).expanduser()
        tokens = Path(str(self.cfg.get("google_tokens", "~/.config/google-calendar-mcp/tokens.json"))).expanduser()
        scopes = []
        if tokens.exists():
            try:
                scopes = str(json.loads(tokens.read_text(encoding="utf-8")).get("scope", "")).split()
            except ValueError:
                pass
        gmail_scopes = [s for s in scopes if "gmail" in s]
        status = "cached-oauth" if cred.exists() and tokens.exists() and gmail_scopes else "incomplete"
        detail = {"credentials_file": str(cred), "token_file": str(tokens),
                  "gmail_scopes": gmail_scopes, "source": "WorkBuddy cached MCP OAuth"}
        if self.gmail_access_token:
            status = "connected"
        elif self.gmail_oauth_error:
            status = "token-refresh-unavailable"
            detail["oauth_error"] = self.gmail_oauth_error
            detail["remediation"] = "Re-authorize the cached Google OAuth connector to renew its refresh token"
        self.set_integration("gmail", status, detail)
        return {"status": status, **detail, "connected": bool(self.gmail_access_token),
                "last_oauth_error": self.gmail_oauth_error}

    def _gmail_token(self) -> str | None:
        if self.gmail_access_token:
            return self.gmail_access_token
        cred = Path(str(self.cfg.get("google_oauth_credentials", "~/.workbuddy/secrets/google-oauth-credentials.json"))).expanduser()
        tokens = Path(str(self.cfg.get("google_tokens", "~/.config/google-calendar-mcp/tokens.json"))).expanduser()
        if not (cred.exists() and tokens.exists()):
            return None
        try:
            client = json.loads(cred.read_text(encoding="utf-8")).get("installed", {})
            saved = json.loads(tokens.read_text(encoding="utf-8"))
            payload = urllib.parse.urlencode({"client_id": client.get("client_id", ""),
                                              "client_secret": client.get("client_secret", ""),
                                              "refresh_token": saved.get("refresh_token", ""),
                                              "grant_type": "refresh_token"}).encode()
            req = urllib.request.Request("https://oauth2.googleapis.com/token", data=payload,
                                         headers={"Content-Type": "application/x-www-form-urlencoded"})
            with urllib.request.urlopen(req, timeout=8) as response:
                self.gmail_access_token = json.loads(response.read())["access_token"]
            self.gmail_oauth_error = None
        except urllib.error.HTTPError as exc:
            reason = f"http-{exc.code}"
            try:
                error = str(json.loads(exc.read()).get("error", ""))
                if re.fullmatch(r"[A-Za-z0-9_]+", error):
                    reason = error
            except Exception:
                pass
            self.gmail_oauth_error = reason
            return None
        except Exception as exc:
            self.gmail_oauth_error = type(exc).__name__
            return None
        return self.gmail_access_token

    def gmail_sync(self, limit=10) -> dict:
        token = self._gmail_token()
        if not token:
            detail = {"reason": "cached OAuth could not be refreshed from this host", "source": "WorkBuddy cached MCP OAuth"}
            if self.gmail_oauth_error:
                detail["oauth_error"] = self.gmail_oauth_error
                detail["remediation"] = "Re-authorize the cached Google OAuth connector to renew its refresh token"
            self.set_integration("gmail", "token-refresh-unavailable", detail)
            self.audit("connector", "gmail.sync", "gmail", "token-refresh-unavailable", method="OAUTH")
            return {"status": "token-refresh-unavailable", "synced": 0, **detail}
        try:
            req = urllib.request.Request(
                f"https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults={max(1, min(50, int(limit)))}",
                headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=8) as response:
                listing = json.loads(response.read())
            messages = []
            for m in listing.get("messages", []):
                req = urllib.request.Request(
                    f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{m['id']}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date",
                    headers={"Authorization": f"Bearer {token}"})
                try:
                    with urllib.request.urlopen(req, timeout=8) as response:
                        messages.append(json.loads(response.read()))
                except Exception:
                    continue
            logs = []
            for m in messages:
                headers = {h["name"].lower(): h["value"] for h in m.get("payload", {}).get("headers", [])}
                logs.append({"uid": f"gmail-{m['id']}", "ts": int(m.get("internalDate", now_ms())),
                             "source": "gmail", "service": "mail", "host": "google-workspace",
                             "status": "ok", "user": headers.get("from", ""),
                             "message": f"Mail received: {headers.get('subject', '(no subject)')}",
                             "attributes": {"from": headers.get("from", ""), "subject": headers.get("subject", ""),
                                            "date": headers.get("date", ""), "labels": m.get("labelIds", []),
                                            "snippet": m.get("snippet", "")[:160]}})
            result = self.ingest(logs, source="gmail")
            self.set_integration("gmail", "connected", {"last_sync": now_ms(), "messages": len(messages),
                                                        "source": "WorkBuddy cached MCP OAuth"})
            return {"status": "connected", "synced": result["accepted"], "messages": len(messages)}
        except Exception as exc:
            detail = {"reason": type(exc).__name__}
            self.set_integration("gmail", "api-unavailable", detail)
            return {"status": "api-unavailable", "synced": 0, **detail}

    def gmail_notify_test(self, send=False) -> dict:
        token = self._gmail_token()
        if not send:
            return {"status": "dry-run", "would_send": True, "channel": "gmail",
                    "subject": "SIEM signal notification test",
                    "body": "Datadog-like SIEM notification wiring test.",
                    "authenticated": bool(token),
                    "note": "No email was sent; set send=true to actually send."}
        if not token:
            return {"status": "token-refresh-unavailable", "sent": False}
        message = "From: me\r\nTo: me\r\nSubject: SIEM signal notification test\r\n\r\nDatadog-like SIEM notification wiring test."
        raw = base64.urlsafe_b64encode(message.encode()).decode()
        req = urllib.request.Request("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
                                     data=jd({"raw": raw}).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=8) as response:
                return {"status": "sent", "sent": True, "id": json.loads(response.read()).get("id")}
        except Exception as exc:
            return {"status": "send-failed", "sent": False, "reason": type(exc).__name__}

    # ---------- MCP bridge ----------
    def mcp_tools(self) -> list[dict]:
        return [
            {"name": "siem_search_logs", "description": "Search SIEM logs with Datadog-like query syntax",
             "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}}},
            {"name": "siem_log_analytics", "description": "Group-by analytics on SIEM logs",
             "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "group_by": {"type": "string"}}}},
            {"name": "siem_list_signals", "description": "List security signals",
             "inputSchema": {"type": "object", "properties": {"status": {"type": "string"}, "severity": {"type": "string"}}}},
            {"name": "siem_triage_signal", "description": "Set signal status, assignee or archive reason",
             "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "status": {"type": "string"},
                                                            "assignee": {"type": "string"}, "archive_reason": {"type": "string"}}}},
            {"name": "siem_create_case", "description": "Create a case and attach signals",
             "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}, "signal_ids": {"type": "array"}}}},
            {"name": "siem_ingest", "description": "Ingest a batch of logs into the SIEM",
             "inputSchema": {"type": "object", "properties": {"logs": {"type": "array"}}}},
            {"name": "siem_gmail_sync", "description": "Sync Gmail message metadata using cached WorkBuddy OAuth",
             "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
            {"name": "siem_overview", "description": "Cloud SIEM overview metrics",
             "inputSchema": {"type": "object", "properties": {}}},
            {"name": "siem_detect", "description": "Evaluate detection rules now or as a historical job",
             "inputSchema": {"type": "object", "properties": {"historical": {"type": "boolean"}}}},
            {"name": "siem_scenarios", "description": "List synthetic investigation packs, counts and the active theme",
             "inputSchema": {"type": "object", "properties": {}}},
            {"name": "siem_correlation_radar", "description": "Build a correlation graph of assets, actors, IPs, techniques, malware and signals",
             "inputSchema": {"type": "object", "properties": {"scenario": {"type": "string"}}}},
            {"name": "siem_traceback", "description": "Trace the attack path from entry point to impacted assets",
             "inputSchema": {"type": "object", "properties": {"scenario": {"type": "string"},
                                                            "asset": {"type": "string"}}}},
            {"name": "siem_kill_chain", "description": "Show ATT&CK tactic stages, cyber kill chain phases and technique counts",
             "inputSchema": {"type": "object", "properties": {"scenario": {"type": "string"}}}},
        ]

    def mcp_call(self, name: str, args: dict):
        if name == "siem_search_logs":
            return self.search(args.get("query", "*"), args.get("limit", 20))
        if name == "siem_log_analytics":
            return self.analytics(args.get("query", "*"), args.get("group_by", "service"), args.get("measure", "count"))
        if name == "siem_list_signals":
            return self.signals(args.get("status"), args.get("severity"))
        if name == "siem_triage_signal":
            return self.triage(args["id"], args)
        if name == "siem_create_case":
            return self.create_case(args)
        if name == "siem_ingest":
            return self.ingest(args.get("logs", []), source="mcp")
        if name == "siem_gmail_sync":
            return self.gmail_sync(args.get("limit", 10))
        if name == "siem_overview":
            return self.overview()
        if name == "siem_detect":
            return self.evaluate_rules(historical=bool(args.get("historical")))
        if name == "siem_scenarios":
            return self.scenarios()
        if name == "siem_correlation_radar":
            return self.correlation_radar(args.get("scenario"))
        if name == "siem_traceback":
            return self.traceback(args.get("scenario"), args.get("asset"))
        if name == "siem_kill_chain":
            return self.kill_chain(args.get("scenario"))
        raise ValueError(f"unknown tool: {name}")

    def health(self) -> dict:
        return {"status": "ok", "service": "siem", "logs": self.one("select count(*) as n from logs")["n"],
                "rules": len(self.rules()), "signals": len(self.signals(limit=10000)),
                "upstream": self.cfg.get("upstream_url"), "time": datetime.now(timezone.utc).isoformat(timespec="seconds")}
