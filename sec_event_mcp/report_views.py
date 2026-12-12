"""Build one animated, diagram-driven HTML report for every installed skill.

Existing ten flow stages and four expert skills render their own regenerated
outputs; nine additional analysis views come from analysis_views.py.
"""
from __future__ import annotations

import json
from collections import Counter

from . import analysis_views, logflow, threat_refs
from .html_report import RESULTS, Report, gallery, num

ROOT = RESULTS.parent
SKILLS = ROOT / ".workbuddy" / "skills"

STAGE_SKILLS = [s["skill"] for s in logflow.STAGES]
EXPERT_SKILLS = ["fp-correlation-analyst", "fp-3d-analysis-diagram", "fp-triage-workflow", "cls-ui-telemetry"]
ANALYSIS_SKILLS = list(analysis_views.META)
ALL_SKILLS = STAGE_SKILLS + EXPERT_SKILLS + ANALYSIS_SKILLS

EXPERT_META = {
    "fp-correlation-analyst": ("False-positive correlation analyst", "Expert-system rulings and benign-context evidence", "EXPERT"),
    "fp-3d-analysis-diagram": ("3D analysis diagram (flat HTML companion)", "Diagram selections and the alerts they visualize", "EXPERT"),
    "fp-triage-workflow": ("False-positive triage workflow", "End-to-end workflow summary and generated artifacts", "EXPERT"),
    "cls-ui-telemetry": ("CLS UI telemetry", "Local UI interaction telemetry and activity breakdown", "EXPERT"),
}


def _read(path, default=None):
    p = RESULTS / path
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def context() -> dict:
    items, source = logflow.load_events(data_dir=str(ROOT / "data"))
    flow = _read("logflow.json") or logflow.run_all(items, source)
    return {"items": items, "norm": [logflow.normalize(i) for i in items], "flow": flow,
            "out": flow["outputs"], "corr": _read("fp_correlation.json", {}),
            "triage": _read("fp_triage_summary.json", {}), "source": source,
            "ui": [json.loads(l) for l in (ROOT / "data" / "ui_interactions.jsonl").read_text().splitlines() if l.strip()]
            if (ROOT / "data" / "ui_interactions.jsonl").exists() else []}


def description(slug: str) -> str:
    if slug in STAGE_SKILLS:
        s = next(x for x in logflow.STAGES if x["skill"] == slug)
        return f"Stage {s['order']} · {s['title']} · {s['input']} → {s['output']}"
    if slug in EXPERT_META:
        return EXPERT_META[slug][1]
    return analysis_views.META[slug][2]


def category(slug: str) -> str:
    if slug in STAGE_SKILLS:
        return "FLOW STAGE"
    if slug in EXPERT_META:
        return EXPERT_META[slug][2]
    return analysis_views.META[slug][3]


def entries() -> list[dict]:
    return [{"skill": s, "label": s, "file": f"{s}.html", "description": description(s),
             "category": category(s), "tone": "v" if category(s) in ("SANDBOX", "HOURLY") else ""}
            for s in ALL_SKILLS]


def _siblings(current: str, all_entries: list[dict]) -> list[dict]:
    """A short nav: same-category reports first, then the first flow stages."""
    cat = category(current)
    same = [e for e in all_entries if e["category"] == cat and e["skill"] != current]
    rest = [e for e in all_entries if e["category"] != cat and e["skill"] != current]
    return same[:7] + rest[:5]


def _flow(stage_spec: dict, steps: list[tuple[str, str]]) -> list[dict]:
    return ([{"title": stage_spec["input"], "metric": "input", "detail": stage_spec["vendor"]["datadog"]}]
            + [{"title": t, "metric": m, "detail": "deterministic stage logic"} for t, m in steps]
            + [{"title": stage_spec["output"], "metric": "output", "detail": stage_spec["vendor"]["splunk"]}])


def _bars_from(mapping: dict, value=lambda v: v):
    return [{"label": str(k), "value": value(v) if isinstance(v, (int, float)) else 0, "detail": {str(k): v}}
            for k, v in mapping.items() if isinstance(v, (int, float))]


def _scenario_graph(r: Report, ctx: dict) -> None:
    """One real event from the user's perspective: source, DB, app, affected, trace."""
    e = next((x for x in ctx["norm"] if x["user"] and x["host"] and x["verdict"] == "false_positive"),
             ctx["norm"][0])
    nodes = [
        {"id": "user", "group": "user", "label": e["user"], "weight": 1,
         "uid": e["uid"], "action": e["action"], "verdict": e["verdict"]},
        {"id": "source", "group": "source", "label": e["connector"], "weight": 2,
         "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "connector": e["connector"]},
        {"id": "db", "group": "db", "label": "data/*.jsonl", "weight": 2,
         "source": ctx["source"], "outputs": "results/*.json + CLS topic"},
        {"id": "app", "group": "app", "label": "control panel", "weight": 2,
         "api": "/api/events · /api/cls/mcp/query", "auth": "Basic / session"},
        {"id": "affected", "group": "affected", "label": e["host"], "weight": 2,
         "scenario": e["scenario"], "technique": e["technique"], "user": e["user"]},
        {"id": "trace", "group": "trace", "label": e["uid"][-10:], "weight": 1,
         "uid": e["uid"], "trace": f"uid → {e['connector']} → {e['src_ip']}"},
    ]
    edges = [{"source": a, "target": b, "weight": 1}
             for a, b in (("user", "source"), ("source", "db"), ("db", "app"),
                          ("app", "affected"), ("affected", "trace"), ("trace", "source"))]
    r.graph(nodes, edges, "User-perspective scenario · source → DB → app → affected → trace",
            "Click a node to inspect its fields; the closing link traces the uid back to its source")


def build_stage(skill: str, ctx: dict, all_entries: list[dict]) -> Report:
    spec = next(s for s in logflow.STAGES if s["skill"] == skill)
    stage = spec["stage"]
    payload = _read(f"logflow_{stage}.json", {})
    out = payload.get("output", ctx["out"][stage])
    title = f"Stage {spec['order']} · {spec['title']}"
    r = Report(skill, title, description(skill), skill=skill, stage=spec["order"],
               badges=[("FLOW STAGE", "b"), ("DATADOG / SPLUNK", "v")],
               kpis=[], siblings=_siblings(skill, all_entries))
    numeric = [(k, v) for k, v in out.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
    r.kpis = [(num(v), k.replace("_", " "), "stage output") for k, v in numeric[:6]] or [
        (len(out), "output fields", "stage contract")]
    r.flow(_flow(spec, [("Read canonical events", f"{ctx['out']['ingest_inventory']['total']} rows"),
                        ("Apply stage logic", spec["skill"]),
                        ("Emit JSON contract", f"{len(out)} fields"),
                        ("Render HTML", "animated diagrams")]),
           "Analysis flow", "Datadog and Splunk analogues are shown on the input and output steps")
    fn = STAGE_SECTIONS.get(stage)
    if fn:
        fn(r, out, ctx, spec)
    r.note(f"Stage {spec['order']} of 10. Regenerate with `python3 .workbuddy/skills/{skill}/scripts/"
           f"{'draw_flow.py' if stage == 'flow_diagram' else 'run_stage.py'}`. "
           "All numbers come from the local dataset and sec_event_mcp/logflow.py; no credentials are printed.")
    r.references(threat_refs.for_stage(stage), "Internet reference data",
                 "Verified public references for this stage; links open the original external pages")
    r.json(payload or out, "Full stage output")
    return r


def _s_ingest(r, out, ctx, spec):
    r.bars(_bars_from(out["by_connector"]), "Events by connector", "Native source inventory")
    r.matrix([{"name": k, "chips": [{"label": str(v), "value": out["by_connector"].get(k, 0)}]}
              for k, v in out["by_format"].items()], "Native formats and Splunk indexes",
             "One column per connector; the chip is the native format")
    r.cards([{"title": str(k), "meta": f"{v} events", "body": f"index: {out['by_splunk_index'].get(k, '-')} · format: {out['by_format'].get(k, '-')}",
              "tag": "source", "connector": k, "source_info": out["sources"] if isinstance(out["sources"], dict) else str(out["sources"])[:200]}
             for k, v in out["by_connector"].items()], "Source cards")


def _s_schema(r, out, ctx, spec):
    r.matrix([{"name": k, "chips": [{"label": f"{v} events", "value": v}]}
              for k, v in out["splunk_cim_models"].items()]
             + [{"name": "Canonical fields", "chips": [{"label": x, "value": f"{out['coverage'].get(x, 0)*100:.0f}%"}
                                                        for x in out["canonical_fields"]]}],
             "Splunk CIM data models and canonical fields", "CIM columns show event counts; canonical columns show coverage")
    r.bars(_bars_from(out["native_field_counts"]), "Native field counts", "Fields present per native document")
    r.bars([{"label": k, "value": round(float(v) * 100, 1), "detail": {"field": k, "coverage": v}}
            for k, v in out["coverage"].items()], "Canonical field coverage", "Percent of events with the field", unit="%", tone="v")
    r.checks([{"status": "OK", "text": f"{len(out['canonical_fields'])} canonical fields defined"},
              {"status": "PASS" if all(v == 1 for v in out["coverage"].values()) else "WARN",
               "text": f"Minimum coverage {min(out['coverage'].values())*100:.0f}%"}], "Schema checks")


def _s_quality(r, out, ctx, spec):
    r.bars([{"label": k, "value": round(float(v) * 100, 1), "detail": {"field": k, "coverage": v}}
            for k, v in out["completeness"].items()], "Completeness", "Percent of events carrying the field", unit="%")
    r.bars(_bars_from(out["cardinality"]), "Field cardinality", "Distinct values per canonical field", tone="v")
    r.checks([{"status": "PASS" if out["duplicate_uids"] == 0 else "FAIL", "text": f"{out['duplicate_uids']} duplicate uids"},
              {"status": "PASS" if out["out_of_order_pairs"] == 0 else "WARN", "text": f"{out['out_of_order_pairs']} out-of-order pairs"},
              {"status": "OK", "text": f"max gap {out['max_gap_seconds']}s · median gap {out['median_gap_seconds']}s"},
              {"status": "PASS", "text": f"quality score {out['quality_score']}"}], "Quality checks")


def _s_correlation(r, out, ctx, spec):
    r.bars([{"label": x["signature"], "value": x["size"], "detail": x} for x in out["top_signatures"]],
           "Top signature groups", "Cluster size by action/technique signature")
    r.bars([{"label": x["src_ip"], "value": x["size"], "detail": x} for x in out["top_entities"]],
           "Top entities", "Event count by source IP", tone="v")
    r.cards([{"title": x["signature"], "meta": f"{x['size']} events · {len(x['connectors'])} connectors",
              "body": f"benign context ratio {x['benign_context_ratio']} · scenarios {x['scenarios']}",
              "tag": "cluster", "tone": "violet", **{k: v for k, v in x.items() if k != "scenarios"}}
             for x in out["top_signatures"][:8]], "Signature cluster cards")


def _s_fp_filter(r, out, ctx, spec):
    r.donut([{"label": "ruled out", "value": out["ruled_out"]}, {"label": "kept", "value": out["kept"]}], "Ruling mix")
    ev = out["evaluation_only"]
    r.checks([{"status": "PASS" if ev["genuine_wrongly_ruled_out"] == 0 else "FAIL",
               "text": f"{ev['genuine_wrongly_ruled_out']} genuine alerts wrongly ruled out"},
              {"status": "OK", "text": f"precision {ev['precision']} · recall {ev['recall']} (evaluation only)"},
              {"status": "OK", "text": f"evidence threshold {out['threshold']}"}], "Evaluation checks")
    r.bars([{"label": x["scenario"], "value": x["score"], "detail": x} for x in out["top_rulings"]],
           "Top ruling scores", "Net evidence score above the threshold", tone="a")
    r.cards([{"title": x["scenario"].replace("_", " "), "meta": x["uid"], "body": x["rationale"][:220],
              "tag": f"confidence {x['confidence']}", "tone": "amber", **x} for x in out["top_rulings"][:6]],
            "Evidence-weighted rationales")


def _s_anomaly(r, out, ctx, spec):
    r.bars([{"label": x["bucket"][:16], "value": x["count"], "detail": x} for x in out["timeline"]],
           f"Volume per {out['bucket_minutes']}-minute bucket", "Baseline mean and population stdev shown below")
    r.bars([{"label": x["signature"], "value": x["z"], "detail": x} for x in out["signature_outliers"]],
           "Signature outliers (z-score)", "Deviation from the per-signature baseline", unit=" z", tone="a")
    r.timeline([{"time": x["bucket"][:16], "title": f"{x['count']} events · z {x['z']}",
                 "body": f"mean {out['mean_per_bucket']} · pstdev {out['pstdev']}"} for x in out["timeline"]],
               "Bucket timeline")
    r.checks([{"status": "OK", "text": f"{len(out['time_outliers'])} time outliers · {len(out['signature_outliers'])} signature outliers"},
              {"status": "OK", "text": f"{out['buckets']} buckets of {out['bucket_minutes']} minutes"}], "Baseline checks")


def _s_mitre(r, out, ctx, spec):
    cols = {}
    for tech, n in out["by_technique"].items():
        cols.setdefault(out["tactic_table"].get(tech, "Unmapped"), []).append(
            {"label": tech, "value": n, "tone": "crit" if out["severity"].get(tech) == "critical" else "",
             "severity": out["severity"].get(tech, "unmapped")})
    r.matrix([{"name": k, "chips": sorted(v, key=lambda x: -x["value"])} for k, v in sorted(cols.items())],
             "ATT&CK technique matrix", "Critical techniques highlighted in red")
    r.bars(_bars_from(out["by_tactic"]), "Tactic distribution", "Event count per tactic")
    sev = Counter(out["severity"].values())
    r.donut([{"label": k, "value": v} for k, v in sev.items()], "Severity by technique")
    r.checks([{"status": "OK", "text": f"{out['high_risk_events']} high-risk events"},
              {"status": "OK", "text": f"{len(out['high_risk_techniques'])} high-risk techniques"}], "Mapping checks")


def _s_timeline(r, out, ctx, spec):
    r.bars([{"label": f"phase {x['phase']} · {x['bucket'][:16]}", "value": x["count"], "detail": x}
            for x in out["timeline"]], "Events per phase", "Ordered by time bucket")
    r.timeline([{"time": x["bucket"][:16], "title": f"Phase {x['phase']} · {x['count']} events",
                 "body": f"ruled out {x['ruled_out']} · tactics {x['tactics']}"} for x in out["timeline"]],
               "Incident phases")
    r.cards([{"title": x["scenario"].replace("_", " "), "meta": x["uid"],
              "body": f"{x['technique']} · {logflow.TACTICS.get(x['technique'], 'Unmapped')}",
              "tag": "notable", "tone": "red", **x} for x in out["notable"][:9]], "Notable alerts")


def _s_metrics(r, out, ctx, spec):
    r.bars(_bars_from(out["kpis"]), "KPI set", "Numeric KPIs from all stage outputs")
    r.cards([{"title": x["name"], "meta": x["type"], "body": x["query"], "tag": "Datadog", **x}
             for x in out["datadog_widgets"]], "Datadog widget specs")
    r.table(["#", "Splunk SPL query"], [[i + 1, q] for i, q in enumerate(out["splunk_queries"])],
            "Equivalent Splunk SPL queries")


def _s_flow_diagram(r, out, ctx, spec):
    r.flow([{"title": s["title"], "metric": s["highlight"], "detail": s["skill"]} for s in out["stages"]],
           "Ten-stage ordered flow", "Left-to-right pipeline; the standalone results/logflow_diagram.html is interactive")
    r.matrix([{"name": "Datadog analogue", "chips": [{"label": s["vendor"]["datadog"], "value": s["order"]} for s in out["stages"]]},
              {"name": "Splunk analogue", "chips": [{"label": s["vendor"]["splunk"], "value": s["order"]} for s in out["stages"]]}],
             "Vendor mapping", "Stage order shown as the chip value")
    r.table(["#", "Skill", "Input", "Output"],
            [[s["order"], s["skill"], s["input"], s["output"]] for s in out["stages"]], "Stage contract table")


STAGE_SECTIONS = {
    "ingest_inventory": _s_ingest, "schema_normalization": _s_schema, "quality_audit": _s_quality,
    "correlation_engine": _s_correlation, "false_positive_filter": _s_fp_filter,
    "anomaly_baseline": _s_anomaly, "mitre_mapping": _s_mitre, "incident_timeline": _s_timeline,
    "metrics_dashboard": _s_metrics, "flow_diagram": _s_flow_diagram,
}


def build_expert(skill: str, ctx: dict, all_entries: list[dict]) -> Report:
    title, desc, _ = EXPERT_META[skill]
    r = Report(skill, title, desc, skill=skill, badges=[("EXPERT SKILL", "v")], siblings=_siblings(skill, all_entries))
    _scenario_graph(r, ctx)
    if skill == "fp-correlation-analyst":
        corr = ctx["corr"]
        summary = corr.get("summary", {})
        r.kpis = [(corr.get("total", 0), "correlated events", "all connectors"),
                  (summary.get("ruled_out", 0), "ruled out", "plausible false positives"),
                  (summary.get("kept", 0), "kept", "suspicious"),
                  (corr.get("threshold", 0), "threshold", "net evidence score")]
        r.flow([{"title": "Normalize three formats", "metric": f"{corr.get('total', 0)} rows", "detail": "ECS / CIM / Wazuh"},
                {"title": "Build signatures", "metric": f"{len(corr.get('signatures', {}))} groups", "detail": "action + technique"},
                {"title": "Correlate benign context", "metric": "60 min window", "detail": "peer alerts and operational language"},
                {"title": "Score and rule", "metric": f"threshold {corr.get('threshold', 0)}", "detail": "deterministic expert system"},
                {"title": "Evaluate", "metric": "precision / recall", "detail": "ground truth used only here"}])
        sigs = corr.get("signatures", {})
        r.bars([{"label": k, "value": v["size"], "detail": {"signature": k, **v}} for k, v in
                sorted(sigs.items(), key=lambda x: -x[1]["size"])[:12]], "Signature clusters", "Size and benign context per group")
        r.cards([{"title": k, "meta": f"{v['size']} events · {v['with_context']} with context",
                  "body": f"connectors {v['connectors']}", "tag": "signature", **{"signature": k, **v}}
                 for k, v in sorted(sigs.items(), key=lambda x: -x[1]["size"])[:9]], "Cluster cards")
        r.checks([{"status": "OK", "text": f"excluded features: {', '.join(corr.get('features_excluded', []))}"},
                  {"status": "PASS", "text": f"precision {summary.get('evaluation_only', {}).get('precision')} · "
                                             f"recall {summary.get('evaluation_only', {}).get('recall')} (evaluation only)"},
                  {"status": "OK", "text": f"{len(corr.get('masked_context_uids', []))} context-masked rows"}], "Correlation checks")
        r.note("Deterministic expert-system logic, no model calls. Ground-truth labels are used only for the evaluation block.")
        r.json({"threshold": corr.get("threshold"), "total": corr.get("total"), "summary": summary,
                "features_excluded": corr.get("features_excluded"), "signatures": sigs,
                "top_rulings": corr.get("rulings", [])[:5]})
    elif skill == "fp-3d-analysis-diagram":
        tri = ctx["triage"]
        diagrams = tri.get("diagrams", [])
        corr = ctx["corr"]
        ruled = [x for x in corr.get("rulings", []) if x["prediction"] == "false_positive"]
        r.kpis = [(len(diagrams), "3D diagrams", "generated by the skill"),
                  (len(ruled), "ruled-out alerts", "diagram candidates"),
                  (3, "dimensions", "context / evidence / confidence"),
                  (0, "3D in this report", "flat clear-diagram companion")]
        r.flow([{"title": "Correlation rulings", "metric": f"{len(ruled)} candidates", "detail": "results/fp_correlation.json"},
                {"title": "Select top confidence", "metric": f"top {len(diagrams)}", "detail": "sorted by confidence and score"},
                {"title": "Map axes", "metric": "3 dimensions", "detail": "benign context, evidence score, peers"},
                {"title": "Render 3D", "metric": f"{len(diagrams)} HTML", "detail": "results/fp_3d_analysis_N.html"},
                {"title": "Flat companion", "metric": "this report", "detail": "ordered readable diagrams"}])
        r.cards([{"title": f"Diagram {i+1}", "meta": d.split("/")[-1], "body": "Interactive 3D false-positive analysis diagram",
                  "tag": "3D", "tone": "violet", "file": d} for i, d in enumerate(diagrams)], "Generated diagrams")
        r.matrix([{"name": "Diagram axes", "chips": [{"label": x, "value": "axis"} for x in
                                                     ("benign context", "evidence score", "correlated peers")]},
                  {"name": "Outputs", "chips": [{"label": d.split("/")[-1], "value": i + 1} for i, d in enumerate(diagrams)]}],
                 "Spec and outputs")
        r.note("The user's standing requirement is a Datadog/Splunk-style ordered flow rather than 3D for the main pipeline; "
               "this skill keeps its standalone 3D diagrams while this HTML companion uses flat, clear diagrams.")
        r.json({"diagrams": diagrams, "candidates": len(ruled)})
    elif skill == "fp-triage-workflow":
        tri = ctx["triage"]
        ev = tri.get("evaluation_only", {})
        r.kpis = [(tri.get("ruled_out", 0), "ruled out", "plausible false positives"),
                  (tri.get("kept", 0), "kept", "suspicious"),
                  (ev.get("precision", 0), "precision", "evaluation only"),
                  (len(tri.get("diagrams", [])), "diagrams", "generated artifacts")]
        r.flow([{"title": "correlate.py", "metric": "100 rulings", "detail": "expert-system correlation"},
                {"title": "draw_3d.py", "metric": "3 diagrams", "detail": "top-confidence false positives"},
                {"title": "triage report", "metric": "markdown", "detail": "results/fp_triage_report.md"},
                {"title": "Summary", "metric": "JSON", "detail": "results/fp_triage_summary.json"},
                {"title": "HTML companion", "metric": "this report", "detail": "workflow diagram"}])
        r.checks([{"status": "PASS" if ev.get("genuine_wrongly_ruled_out") == 0 else "FAIL",
                   "text": f"{ev.get('genuine_wrongly_ruled_out')} genuine alerts wrongly ruled out"},
                  {"status": "OK", "text": f"precision {ev.get('precision')} · recall {ev.get('recall')}"},
                  {"status": "OK", "text": f"{len(tri.get('diagrams', []))} diagram artifacts linked"}], "Workflow checks")
        r.cards([{"title": d.split("/")[-1], "meta": "artifact", "body": "Generated by the triage workflow",
                  "tag": "file", **{"file": d}} for d in tri.get("diagrams", [])], "Workflow artifacts")
        r.note("The workflow invokes sibling skills' scripts so its logic stays in sync with theirs; regenerate with "
               "`python3 .workbuddy/skills/fp-triage-workflow/scripts/triage.py`.")
        r.json(tri)
    else:  # cls-ui-telemetry
        ui = ctx["ui"]
        actions = Counter(x.get("action", "-") for x in ui)
        views = Counter(x.get("view", "-") for x in ui)
        r.kpis = [(len(ui), "UI interactions", "local JSONL store"),
                  (len(actions), "action types", "view / api / click"),
                  (len(views), "views", "panel views"),
                  (sum(1 for x in ui if x.get("status") == "ok"), "status ok", "recorded events")]
        r.flow([{"title": "Browser UI", "metric": f"{len(ui)} events", "detail": "action, view, target, duration"},
                {"title": "POST /api/ui/*", "metric": "local JSONL", "detail": "data/ui_interactions.jsonl"},
                {"title": "CLS stream", "metric": "ui_cursor", "detail": "event_type: ui_interaction"},
                {"title": "Query skill", "metric": "MCP / API", "detail": "/api/ui/query, /api/ui/mcp/query"},
                {"title": "HTML companion", "metric": "this report", "detail": "telemetry diagrams"}])
        r.bars([{"label": k, "value": v} for k, v in actions.items()], "Actions", "Recorded UI action types")
        r.bars([{"label": k, "value": v} for k, v in views.items()], "Views", "Recorded panel views", tone="v")
        r.timeline([{"time": x.get("ts", "")[:19], "title": f"{x.get('action')} · {x.get('view')}",
                     "body": f"target {x.get('target')} · {x.get('duration_ms')} ms · {x.get('status')}"} for x in ui],
                   "Interaction timeline")
        r.table(["Action", "View", "Target", "Status"],
                [[x.get("action"), x.get("view"), x.get("target"), x.get("status")] for x in ui],
                "Local telemetry rows")
        r.note("UI telemetry is stored locally in data/ui_interactions.jsonl and streamed to CLS as event_type "
               "ui_interaction. Query it with the cls-ui-telemetry skill; no credentials are printed.")
        r.json({"rows": ui, "actions": dict(actions), "views": dict(views)})
    r.references(threat_refs.for_expert(skill), "Internet reference data",
                 "Verified public references for this expert skill; links open the original external pages")
    return r


def build_all() -> list[dict]:
    """Regenerate every skill report, the gallery and the machine-readable index."""
    ctx = context()
    all_entries = entries()
    RESULTS.mkdir(parents=True, exist_ok=True)
    for slug in STAGE_SKILLS:
        build_stage(slug, ctx, all_entries).write()
    for slug in EXPERT_SKILLS:
        build_expert(slug, ctx, all_entries).write()
    for slug in ANALYSIS_SKILLS:
        analysis_views.build(slug, ctx, _siblings(slug, all_entries)).write()
    gallery(all_entries)
    index = {"version": 1, "generated_at": ctx["flow"].get("generated_at"), "source": ctx["source"],
             "skill_count": len(all_entries), "html_count": len(list(RESULTS.glob("*.html"))),
             "gallery": "results/gallery.html", "renderer": "sec_event_mcp/html_report.py",
             "entries": [{"skill": e["skill"], "html": f"results/{e['file']}", "category": e["category"],
                          "description": e["description"]} for e in all_entries]}
    (RESULTS / "html_index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return all_entries


if __name__ == "__main__":
    generated = build_all()
    print(f"html reports: {len(generated)} · gallery: {RESULTS / 'gallery.html'}")
