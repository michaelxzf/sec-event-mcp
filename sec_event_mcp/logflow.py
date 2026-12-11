"""Ordered ten-stage log-analysis flow for the sec-event-mcp dataset.

Deterministic stages, each mirroring a Datadog Log Management / Splunk platform
capability. ``run_all`` executes them in order and returns one JSON document used
by the ten project skills and the flow diagram generator.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import statistics
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / ".workbuddy" / "skills"

STAGES = [
    {"order": 1, "skill": "log-ingest-inventory", "stage": "ingest_inventory",
     "title": "Ingestion inventory", "input": "raw events", "output": "source map and counts",
     "vendor": {"datadog": "Log sources, facets and indexes", "splunk": "| metadata type=sourcetypes / indexes"}},
    {"order": 2, "skill": "log-schema-normalization", "stage": "schema_normalization",
     "title": "Schema normalization", "input": "native ECS/CIM/Wazuh documents", "output": "canonical attributes",
     "vendor": {"datadog": "Standard attributes (service, env, host, source, status)", "splunk": "CIM data models / props.conf"}},
    {"order": 3, "skill": "log-quality-audit", "stage": "quality_audit",
     "title": "Log quality audit", "input": "canonical attributes", "output": "completeness, skew, cardinality",
     "vendor": {"datadog": "Log indexes and quality metrics", "splunk": "_indextime lag / | dbinspect"}},
    {"order": 4, "skill": "log-correlation-engine", "stage": "correlation_engine",
     "title": "Correlation engine", "input": "clean canonical events", "output": "signature and entity clusters",
     "vendor": {"datadog": "Trace/log correlation by attributes", "splunk": "transaction / stats by fields"}},
    {"order": 5, "skill": "log-false-positive-filter", "stage": "false_positive_filter",
     "title": "False-positive filter", "input": "correlation clusters", "output": "evidence-weighted rulings",
     "vendor": {"datadog": "Monitor muting / Downtime", "splunk": "ES notable event suppression"}},
    {"order": 6, "skill": "log-anomaly-baseline", "stage": "anomaly_baseline",
     "title": "Anomaly baseline", "input": "rulings and time buckets", "output": "z-score outliers",
     "vendor": {"datadog": "Anomaly monitors", "splunk": "ITSI / | anomalydetection"}},
    {"order": 7, "skill": "log-mitre-mapping", "stage": "mitre_mapping",
     "title": "MITRE ATT&CK mapping", "input": "techniques from clusters", "output": "tactic/severity heatmap",
     "vendor": {"datadog": "Security signals", "splunk": "ES MITRE lookups / risk scores"}},
    {"order": 8, "skill": "log-incident-timeline", "stage": "incident_timeline",
     "title": "Incident timeline", "input": "mapped alerts", "output": "ordered phases and events",
     "vendor": {"datadog": "Event stream", "splunk": "timechart / transaction"}},
    {"order": 9, "skill": "log-metrics-dashboard", "stage": "metrics_dashboard",
     "title": "Metrics dashboard", "input": "all stage outputs", "output": "KPIs and dashboard widgets",
     "vendor": {"datadog": "Dashboard widgets / monitors", "splunk": "stats / timechart / datamodel"}},
    {"order": 10, "skill": "log-flow-diagram", "stage": "flow_diagram",
     "title": "Flow visualization", "input": "ordered stage outputs", "output": "interactive flow diagram",
     "vendor": {"datadog": "Service map / pipeline view", "splunk": "Data flow / lineage diagrams"}},
]

CIM_MODELS = {"authentication": ["logon-failure", "logon", "sudo-to-root", "logon-failure-then-success"],
              "network": ["port-scan", "large-outbound-transfer", "executable-download"],
              "endpoint": ["process-started", "sudo-to-root"],
              "web": ["http-post"],
              "change": ["audit-cleared"]}
TACTICS = {"T1110": "Credential Access", "T1078": "Defense Evasion / Persistence",
           "T1059": "Execution", "T1505.003": "Persistence", "T1548": "Privilege Escalation",
           "T1041": "Exfiltration", "T1105": "Command and Control / Ingress",
           "T1021": "Lateral Movement", "T1496": "Impact", "T1046": "Discovery",
           "T1110.004": "Credential Access", "T1021.002": "Lateral Movement",
           "T1070": "Defense Evasion", "T1071": "Command and Control",
           "T1190": "Initial Access", "T1562": "Defense Evasion"}
HIGH_RISK = {"T1059", "T1505.003", "T1548", "T1041", "T1105", "T1078", "T1496"}
SPLUNK_INDEX = {"elastic": ".alerts-security.alerts", "splunk": "notable", "wazuh": "wazuh-alerts-*"}
FORMAT = {"elastic": "Elastic Common Schema 8.11", "splunk": "Splunk CIM / HEC", "wazuh": "Wazuh alerts.json"}
FIELDS = ("uid", "connector", "scenario", "action", "technique", "src_ip", "dst_ip",
          "user", "host", "message", "benign_reason")


def load_events(base_url: str = "http://43.173.160.204:8088", user: str = "mike",
                input_file: str | None = None, data_dir: str = "data") -> tuple[list[dict], str]:
    if input_file:
        data = json.loads(Path(input_file).read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else (data.get("items") or [])
        return items, f"file:{input_file}"
    password = os.environ.get("SEC_EVENT_WEB_PASSWORD", "")
    if password:
        url = f"{base_url.rstrip('/')}/api/events?limit=1000"
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        request = urllib.request.Request(url, headers={"Authorization": f"Basic {token}"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)["items"], f"api:{url}"
    items = []
    for path in sorted(Path(data_dir).glob("*/events.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return items, f"local:{data_dir}"


def normalize(item: dict) -> dict:
    doc, connector = item["event"], item["connector"]
    out = {"uid": item["uid"], "connector": connector, "scenario": item["scenario"],
           "generated_at": item["generated_at"], "action": "", "technique": "",
           "src_ip": "", "dst_ip": "", "user": "", "host": "", "message": "",
           "benign_reason": "", "verdict": item["verdict"],
           "native_fields": sorted(doc if isinstance(doc, dict) else [])}
    if connector == "elastic":
        out.update({"message": doc.get("message", ""), "action": doc.get("event.action", ""),
                    "technique": ",".join(doc.get("threat.technique.id", [])),
                    "src_ip": doc.get("source.ip", ""), "dst_ip": doc.get("destination.ip", ""),
                    "user": doc.get("user.name", ""), "host": doc.get("host.name", ""),
                    "benign_reason": doc.get("labels.benign_reason", "") or ""})
    elif connector == "splunk":
        payload = doc["event"]
        out.update({"message": payload.get("description", ""), "action": payload.get("action", ""),
                    "technique": payload.get("mitre_technique", "") or "",
                    "src_ip": payload.get("src", ""), "dst_ip": payload.get("dest", ""),
                    "user": payload.get("user", ""), "host": doc.get("host", ""),
                    "benign_reason": payload.get("benign_reason", "") or ""})
    else:
        out.update({"message": doc["rule"].get("description", ""),
                    "action": doc["data"].get("action", ""),
                    "technique": ",".join(doc["rule"].get("mitre", {}).get("id", [])),
                    "src_ip": doc["data"].get("srcip", ""), "dst_ip": doc["data"].get("dstip", ""),
                    "user": doc["data"].get("srcuser", ""), "host": doc["agent"].get("name", ""),
                    "benign_reason": (doc.get("labels") or {}).get("benign_reason", "") or ""})
    try:
        out["ts_ms"] = int(datetime.fromisoformat(out["generated_at"].replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        out["ts_ms"] = 0
    action = out["action"].lower()
    out["cim_model"] = next((model for model, keys in CIM_MODELS.items()
                             if any(key in action for key in keys)), "network")
    out["dd"] = {"service": f"sec-events-{connector}", "env": "lab", "host": out["host"],
                 "source": FORMAT[connector], "status": "warn"}
    out["splunk"] = {"index": SPLUNK_INDEX[connector], "sourcetype": f"sec:{connector}",
                     "cim_model": out["cim_model"]}
    return out


def _top(counter: Counter, n: int = 10) -> dict:
    return dict(counter.most_common(n))


def stage_ingest_inventory(items: list[dict], ctx: dict) -> dict:
    by_connector = Counter(i["connector"] for i in items)
    return {"total": len(items), "by_connector": dict(by_connector),
            "by_format": FORMAT, "by_splunk_index": SPLUNK_INDEX,
            "sources": ["GET /api/events", "data/<connector>/events.jsonl",
                        "CLS topic 7d35edbd-ad89-45d1-86f7-405e2ebdac2b",
                        "data/ui_interactions.jsonl"],
            "source_used": ctx["source"], "per_connector": {k: {"events": v, "format": FORMAT[k],
                           "index": SPLUNK_INDEX[k]} for k, v in by_connector.items()}}


def stage_schema_normalization(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    coverage = {f: round(sum(bool(r.get(f)) for r in records) / len(records), 3) for f in FIELDS}
    return {"canonical_fields": list(FIELDS), "coverage": coverage,
            "datadog_standard_attributes": ["service", "env", "host", "source", "status"],
            "splunk_cim_models": _top(Counter(r["cim_model"] for r in records)),
            "native_field_counts": {k: len({f for r in records if r["connector"] == k
                                          for f in r["native_fields"]})
                                    for k in {r["connector"] for r in records}},
            "mapping": {k: {"datadog_service": f"sec-events-{k}", "splunk_index": SPLUNK_INDEX[k],
                            "sourcetype": f"sec:{k}", "format": FORMAT[k]} for k in SPLUNK_INDEX}}


def stage_quality_audit(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    uids = [r["uid"] for r in records]
    stamps = sorted(r["ts_ms"] for r in records if r["ts_ms"])
    out_of_order = sum(records[i]["ts_ms"] > records[i + 1]["ts_ms"]
                       for i in range(len(records) - 1)) if records else 0
    completeness = {f: round(sum(bool(r.get(f)) for r in records) / len(records), 3) for f in FIELDS}
    gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
    return {"total": len(records), "duplicate_uids": len(uids) - len(set(uids)),
            "out_of_order_pairs": out_of_order,
            "first_ts": datetime.fromtimestamp(stamps[0] / 1000, timezone.utc).isoformat() if stamps else None,
            "last_ts": datetime.fromtimestamp(stamps[-1] / 1000, timezone.utc).isoformat() if stamps else None,
            "max_gap_seconds": round(max(gaps) / 1000, 1) if gaps else 0,
            "median_gap_seconds": round(statistics.median(gaps) / 1000, 1) if gaps else 0,
            "completeness": completeness,
            "cardinality": {f: len({r.get(f) for r in records}) for f in FIELDS},
            "quality_score": round(sum(completeness[f] for f in FIELDS if f != "benign_reason")
                                   / (len(FIELDS) - 1), 3)}


def stage_correlation_engine(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    signatures, entities = defaultdict(list), defaultdict(list)
    for r in records:
        signatures[(r["action"], r["technique"])].append(r)
        if r["src_ip"]:
            entities[r["src_ip"]].append(r)
    clusters = [{"signature": f"{k[0]}/{k[1]}", "size": len(v),
                 "connectors": sorted({r["connector"] for r in v}),
                 "benign_context_ratio": round(sum(bool(r["benign_reason"]) for r in v) / len(v), 3),
                 "scenarios": _top(Counter(r["scenario"] for r in v), 5)}
                for k, v in signatures.items()]
    clusters.sort(key=lambda c: c["size"], reverse=True)
    entity_clusters = [{"src_ip": k, "size": len(v), "connectors": sorted({r["connector"] for r in v})}
                       for k, v in entities.items()]
    entity_clusters.sort(key=lambda c: c["size"], reverse=True)
    return {"signature_groups": len(clusters), "entity_groups": len(entity_clusters),
            "cross_source_groups": sum(len(c["connectors"]) > 1 for c in clusters),
            "top_signatures": clusters[:12], "top_entities": entity_clusters[:8]}


def stage_false_positive_filter(items: list[dict], ctx: dict) -> dict:
    path = SKILLS / "fp-correlation-analyst" / "scripts" / "correlate.py"
    spec = importlib.util.spec_from_file_location("fp_correlation_script", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    report = module.correlate(items, ctx.get("threshold", 4.0), 60)
    ctx["fp_report"] = report
    ruled = [r for r in report["rulings"] if r["prediction"] == "false_positive"]
    return {"threshold": report["threshold"], "ruled_out": len(ruled),
            "kept": report["total"] - len(ruled),
            "evaluation_only": report["summary"]["evaluation_only"],
            "top_rulings": [{"uid": r["uid"], "scenario": r["scenario"], "score": r["score"],
                             "confidence": r["confidence"], "correlated_uids": r["correlated_uids"],
                             "rationale": r["rationale"]} for r in
                            sorted(ruled, key=lambda r: r["score"], reverse=True)[:8]]}


def _zscores(values: list[int]) -> list[float]:
    if len(values) < 2:
        return [0.0] * len(values)
    mean = statistics.mean(values)
    dev = statistics.pstdev(values) or 1
    return [round((v - mean) / dev, 2) for v in values]


def stage_anomaly_baseline(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    buckets = Counter(r["ts_ms"] // 600000 for r in records)
    keys = sorted(buckets)
    counts = [buckets[k] for k in keys]
    scores = _zscores(counts)
    timeline = [{"bucket": datetime.fromtimestamp(k * 600000 / 1000, timezone.utc).isoformat(),
                 "count": c, "z": z} for k, c, z in zip(keys, counts, scores)]
    signature_counts = Counter(f"{r['action']}/{r['technique']}" for r in records)
    sig_scores = _zscores(list(signature_counts.values()))
    sig_outliers = [{"signature": k, "count": v, "z": z} for (k, v), z in
                    zip(signature_counts.items(), sig_scores) if abs(z) >= 2]
    return {"bucket_minutes": 10, "buckets": len(keys),
            "mean_per_bucket": round(statistics.mean(counts), 2) if counts else 0,
            "pstdev": round(statistics.pstdev(counts), 2) if len(counts) > 1 else 0,
            "time_outliers": [t for t in timeline if abs(t["z"]) >= 2],
            "signature_outliers": sig_outliers, "timeline": timeline[-30:]}


def stage_mitre_mapping(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    by_technique = Counter(r["technique"] for r in records if r["technique"])
    by_tactic = Counter(TACTICS.get(t, "Unmapped") for t in by_technique.elements())
    return {"techniques": len(by_technique), "by_technique": _top(by_technique, 20),
            "by_tactic": dict(by_tactic), "high_risk_techniques": sorted(HIGH_RISK & set(by_technique)),
            "high_risk_events": sum(by_technique[t] for t in HIGH_RISK),
            "severity": {t: ("critical" if t in HIGH_RISK else "medium") for t in by_technique},
            "tactic_table": TACTICS}


def stage_incident_timeline(items: list[dict], ctx: dict) -> dict:
    records = sorted(ctx["records"], key=lambda r: r["ts_ms"])
    phases = defaultdict(list)
    for r in records:
        phases[r["ts_ms"] // 600000].append(r)
    ruled = {r["uid"] for r in ctx.get("fp_report", {}).get("rulings", [])
             if r["prediction"] == "false_positive"}
    ordered = [{"phase": i + 1, "bucket": datetime.fromtimestamp(k * 600000 / 1000, timezone.utc).isoformat(),
                "count": len(v), "ruled_out": sum(r["uid"] in ruled for r in v),
                "tactics": _top(Counter(TACTICS.get(r["technique"], "Unmapped") for r in v), 4),
                "events": [{"uid": r["uid"], "scenario": r["scenario"], "action": r["action"],
                            "technique": r["technique"], "connector": r["connector"]} for r in v[:4]]}
               for i, (k, v) in enumerate(sorted(phases.items()))]
    return {"phases": len(ordered), "timeline": ordered,
            "notable": [{"uid": r["uid"], "scenario": r["scenario"], "technique": r["technique"]}
                        for r in records if r["technique"] in HIGH_RISK][:12]}


def stage_metrics_dashboard(items: list[dict], ctx: dict) -> dict:
    records = ctx["records"]
    outputs = ctx["outputs"]
    verdicts = Counter(r["verdict"] for r in records)
    return {
        "kpis": {"total_events": len(records), "false_positive": verdicts["false_positive"],
                 "true_positive": verdicts["true_positive"],
                 "fp_ratio": round(verdicts["false_positive"] / len(records), 3),
                 "unique_sources": len({r["src_ip"] for r in records}),
                 "connectors": len({r["connector"] for r in records}),
                 "signature_groups": outputs["correlation_engine"]["signature_groups"],
                 "quality_score": outputs["quality_audit"]["quality_score"],
                 "ruled_out": outputs["false_positive_filter"]["ruled_out"],
                 "tactics": len(outputs["mitre_mapping"]["by_tactic"])},
        "datadog_widgets": [{"type": "toplist", "name": "Top MITRE techniques",
                             "query": "source:sec-events-* | top k:technique"},
                            {"type": "timeseries", "name": "Alert volume (10m)",
                             "query": "source:sec-events-* | timeseries 10m count"},
                            {"type": "query_value", "name": "False-positive ratio",
                             "query": "status:warn | ratio(false_positive)"}],
        "splunk_queries": ["index=* sourcetype=sec:* | stats count by sourcetype",
                           "index=* sourcetype=sec:* | timechart span=10m count",
                           "index=* | stats count by technique | sort - count",
                           "index=* | eval risk=if(technique IN('T1059','T1548'),'critical','medium') | stats count by risk"],
    }


def stage_flow_diagram(items: list[dict], ctx: dict) -> dict:
    outputs = ctx["outputs"]
    highlights = {
        "ingest_inventory": f"{outputs['ingest_inventory']['total']} events / {len(outputs['ingest_inventory']['by_connector'])} connectors",
        "schema_normalization": f"{len(FIELDS)} canonical fields",
        "quality_audit": f"score {outputs['quality_audit']['quality_score']}",
        "correlation_engine": f"{outputs['correlation_engine']['signature_groups']} signature groups",
        "false_positive_filter": f"{outputs['false_positive_filter']['ruled_out']} ruled out",
        "anomaly_baseline": f"{len(outputs['anomaly_baseline']['time_outliers'])} time outliers",
        "mitre_mapping": f"{outputs['mitre_mapping']['techniques']} techniques",
        "incident_timeline": f"{outputs['incident_timeline']['phases']} phases",
        "metrics_dashboard": f"{outputs['metrics_dashboard']['kpis']['total_events']} KPI events",
        "flow_diagram": "10 stages in order",
    }
    return {"stages": [{**s, "highlight": highlights[s["stage"]]} for s in STAGES],
            "mode": "flow", "layout": "left-to-right ordered flow"}


FUNCS = {"ingest_inventory": stage_ingest_inventory, "schema_normalization": stage_schema_normalization,
         "quality_audit": stage_quality_audit, "correlation_engine": stage_correlation_engine,
         "false_positive_filter": stage_false_positive_filter, "anomaly_baseline": stage_anomaly_baseline,
         "mitre_mapping": stage_mitre_mapping, "incident_timeline": stage_incident_timeline,
         "metrics_dashboard": stage_metrics_dashboard, "flow_diagram": stage_flow_diagram}


def run_all(items: list[dict], source: str, threshold: float = 4.0) -> dict:
    ctx = {"source": source, "threshold": threshold, "records": [normalize(i) for i in items],
           "outputs": {}}
    for spec in STAGES:
        ctx["outputs"][spec["stage"]] = FUNCS[spec["stage"]](items, ctx)
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": source, "threshold": threshold, "mode": "flow",
            "manifest": STAGES, "outputs": ctx["outputs"]}


def run_stage(stage: str, **kwargs) -> dict:
    """Run one stage (with its upstream dependencies) and persist its output."""
    items, source = load_events(kwargs.get("base_url", "http://43.173.160.204:8088"),
                                kwargs.get("user", "mike"), kwargs.get("input_file"),
                                kwargs.get("data_dir", "data"))
    report = run_all(items, source, kwargs.get("threshold", 4.0))
    out = Path(kwargs.get("output") or f"results/logflow_{stage}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    spec = next(s for s in STAGES if s["stage"] == stage)
    payload = {"order": spec["order"], "skill": spec["skill"], "stage": stage,
               "vendor": spec["vendor"], "source": source,
               "generated_at": report["generated_at"], "output": report["outputs"][stage]}
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"order": spec["order"], "skill": spec["skill"], "stage": stage,
                      "summary": report["outputs"][stage], "report": str(out)}, indent=2)[:4000])


def main() -> None:
    parser = argparse.ArgumentParser(description="Ordered ten-stage log-analysis flow")
    parser.add_argument("--stage", choices=list(FUNCS), help="run one stage")
    parser.add_argument("--base-url", default="http://43.173.160.204:8088")
    parser.add_argument("--user", default="mike")
    parser.add_argument("--input", dest="input_file")
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--threshold", type=float, default=4.0)
    parser.add_argument("--output", default="results/logflow.json")
    args = parser.parse_args()
    if args.stage:
        run_stage(args.stage, base_url=args.base_url, user=args.user,
                  input_file=args.input_file, data_dir=args.data_dir,
                  threshold=args.threshold)
        return
    items, source = load_events(args.base_url, args.user, args.input_file, args.data_dir)
    report = run_all(items, source, args.threshold)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"source: {source} · {len(items)} events · 10 stages")
    for spec in STAGES:
        print(f"  {spec['order']:2d}. {spec['skill']:<28} {report['outputs']['flow_diagram']['stages'][spec['order']-1]['highlight']}")
    print(f"report: {out}")


if __name__ == "__main__":
    main()
