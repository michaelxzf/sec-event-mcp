#!/usr/bin/env python3
"""Build five consolidated reports, each driven by one distinct diagram type.

The 24 skills are grouped into five diagram families. Decorative effects can be
switched off with the Focus diagrams button and every animation can be replayed.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sec_event_mcp import logflow, report_views  # noqa: E402
from sec_event_mcp.html_report import RESULTS, Report, gallery  # noqa: E402

GROUPS = {
    "radar": {
        "title": "Tactic radar · mapping and risk",
        "subtitle": "Consolidates mapping, ATT&CK, AI-risk, identity-matrix and reference skills",
        "skills": ["log-mitre-mapping", "log-mitre-attack-flow", "log-ai-security-analysis",
                   "log-identity-risk-matrix", "log-threat-intel-references"],
        "description": "Radar of observed tactics split by verdict",
    },
    "linkage": {
        "title": "Attack-path linkage graph",
        "subtitle": "Consolidates correlation, attack-path, flow-diagram and expert correlation skills",
        "skills": ["log-correlation-engine", "log-attack-path-graph", "log-flow-diagram",
                   "fp-correlation-analyst", "fp-3d-analysis-diagram"],
        "description": "Animated node-link graph of connector → scenario → technique",
    },
    "sankey": {
        "title": "Egress volume ribbons",
        "subtitle": "Consolidates ingest, normalization, quality, metrics and egress-volume skills",
        "skills": ["log-ingest-inventory", "log-schema-normalization", "log-quality-audit",
                   "log-metrics-dashboard", "log-egress-volume-flow"],
        "description": "Proportional connector → scenario → destination ribbons",
    },
    "heatmap": {
        "title": "False-positive and anomaly heatmap",
        "subtitle": "Consolidates filtering, baseline, checkup, hourly and triage skills",
        "skills": ["log-false-positive-filter", "log-anomaly-baseline", "log-false-positive-checkup",
                   "log-hourly-high-relevance", "fp-triage-workflow"],
        "description": "Verdict × scenario heatmap of benign-context coverage",
    },
    "timeline": {
        "title": "Incident and detonation timeline",
        "subtitle": "Consolidates incident, malware, sandbox and UI-telemetry skills",
        "skills": ["log-incident-timeline", "log-malware-analysis",
                   "log-sandbox-binary-analysis", "cls-ui-telemetry"],
        "description": "Ordered incident steps with a replayable detonation tail",
    },
}
ORDER = list(GROUPS)
assert sum(len(g["skills"]) for g in GROUPS.values()) == 24


def siblings() -> list[dict]:
    return [{"file": f"diagram-{k}.html", "label": k.upper()} for k in ORDER]


def base(key: str, kpis: list[tuple]) -> Report:
    g = GROUPS[key]
    return Report(f"diagram-{key}", g["title"], g["subtitle"], skill=f"diagram-{key}",
                  badges=[(f"DIAGRAM {ORDER.index(key) + 1}/5", "v"), ("5 AUTO RUN", "b")],
                  kpis=kpis, siblings=siblings(), theme=key)


SECONDARY = {"radar": "bars", "linkage": "donut", "sankey": "matrix",
             "heatmap": "timeline", "timeline": "heatmap"}


def scenario(r: Report, ctx) -> Report:
    """One real event from the user's perspective, traced back to its source."""
    e = next((x for x in ctx["norm"] if x["user"] and x["host"] and x["verdict"] == "false_positive"),
             ctx["norm"][0])
    r.flow([{"title": "User perspective", "metric": e["user"], "detail": f"{e['action']} · {e['verdict']}"},
            {"title": "Source", "metric": e["connector"], "detail": f"{e['src_ip']} → {e['dst_ip']}"},
            {"title": "DB / store", "metric": "data/*.jsonl", "detail": f"{ctx['source']} · results/*.json"},
            {"title": "App", "metric": "web control panel", "detail": "authenticated /api/events and /api/cls/mcp/query"},
            {"title": "Affected", "metric": e["host"], "detail": f"{e['scenario']} · {e['technique']}"},
            {"title": "Trace source", "metric": e["uid"], "detail": f"uid → {e['connector']} → {e['src_ip']}"}],
           "User-perspective scenario · source → DB → app → affected → trace",
           "One real event traced end to end; click any step to inspect its fields")
    return r


def secondary(r: Report, ctx, key: str) -> Report:
    """A second, different clickable chart type for this report."""
    norm = ctx["norm"]
    kind = SECONDARY[key]
    if kind == "bars":
        c = Counter(e["connector"] for e in norm)
        r.bars([{"label": k, "value": v, "detail": {"connector": k, "events": v}} for k, v in c.most_common()],
               "Connector volume", "Click a bar for its exact event count")
    elif kind == "donut":
        c = Counter(e["verdict"] for e in norm)
        r.donut([{"label": k, "value": v} for k, v in c.most_common()],
                "Verdict split", "Click a segment for its exact event count")
    elif kind == "matrix":
        cols = [{"name": "Top scenarios", "chips": [{"label": s, "value": n} for s, n in
                                                   Counter(e["scenario"] for e in norm).most_common(8)]},
                {"name": "Top techniques", "chips": [{"label": t, "value": n} for t, n in
                                                     Counter(e["technique"] for e in norm).most_common(8)]}]
        r.matrix(cols, "Scenario and technique chips", "Click any chip to inspect it")
    elif kind == "timeline":
        ordered = sorted(norm, key=lambda e: e["ts_ms"])
        buckets = [ordered[i:i + 25] for i in range(0, min(100, len(ordered)), 25)]
        r.timeline([{"time": f"step {i:02d}", "title": Counter(e["scenario"] for e in b).most_common(1)[0][0],
                     "body": f"{len(b)} events · {len(set(e['connector'] for e in b))} connectors"}
                    for i, b in enumerate(buckets, 1)],
                   "Event sequence", "Click a step to inspect its bucket")
    elif kind == "heatmap":
        rows = ["true_positive", "false_positive"]
        cols = [s for s, _ in Counter(e["scenario"] for e in norm).most_common(5)]
        cells = {(v, s): sum(1 for e in norm if e["verdict"] == v and e["scenario"] == s) for v in rows for s in cols}
        r.heatmap(rows, cols, cells, "Verdict × scenario", "Click a cell for its exact value")
    return r


def common(r: Report, key: str, ctx) -> Report:
    scenario(r, ctx)
    secondary(r, ctx, key)
    return r


def radar(ctx) -> tuple[Report, dict]:
    norm = ctx["norm"]
    tactics = [logflow.TACTICS.get(e["technique"], "Unmapped") for e in norm]
    axes = [t for t, _ in Counter(tactics).most_common(6)]
    series = []
    for verdict in ("true_positive", "false_positive"):
        c = Counter(logflow.TACTICS.get(e["technique"], "Unmapped") for e in norm if e["verdict"] == verdict)
        series.append({"name": verdict, "values": [c[t] for t in axes]})
    payload = {"diagram": "radar", "axes": axes, "series": series,
               "consolidated_skills": GROUPS["radar"]["skills"]}
    r = base("radar", [(len(axes), "tactic axes", "radar dimensions"),
                       (len(norm), "events", "local dataset"),
                       (len(GROUPS["radar"]["skills"]), "skills", "consolidated")])
    r.radar(axes, series, "Tactic radar by verdict",
            "Each axis is an observed ATT&CK tactic; the two polygons compare genuine and false-positive events")
    return r, payload


def linkage(ctx) -> tuple[Report, dict]:
    norm = ctx["norm"]
    conns = [c for c, _ in Counter(e["connector"] for e in norm).most_common(3)]
    scens = [s for s, _ in Counter(e["scenario"] for e in norm).most_common(4)]
    techs = [t for t, _ in Counter(e["technique"] for e in norm).most_common(4)]
    nodes = ([{"id": f"c:{c}", "group": "connector", "label": c, "weight": sum(1 for e in norm if e["connector"] == c)} for c in conns]
             + [{"id": f"s:{s}", "group": "scenario", "label": s, "weight": sum(1 for e in norm if e["scenario"] == s)} for s in scens]
             + [{"id": f"t:{t}", "group": "technique", "label": t, "weight": sum(1 for e in norm if e["technique"] == t)} for t in techs])
    cs = Counter((e["connector"], e["scenario"]) for e in norm if e["connector"] in conns and e["scenario"] in scens)
    st = Counter((e["scenario"], e["technique"]) for e in norm if e["scenario"] in scens and e["technique"] in techs)
    edges = ([{"source": f"c:{c}", "target": f"s:{s}", "weight": n} for (c, s), n in cs.items()]
             + [{"source": f"s:{s}", "target": f"t:{t}", "weight": n} for (s, t), n in st.items()])
    payload = {"diagram": "linkage", "nodes": nodes, "edges": edges,
               "consolidated_skills": GROUPS["linkage"]["skills"]}
    r = base("linkage", [(len(nodes), "nodes", "three columns"),
                         (len(edges), "weighted links", "animated"),
                         (len(GROUPS["linkage"]["skills"]), "skills", "consolidated")])
    r.graph(nodes, edges, "Connector → scenario → technique linkage",
            "Animated links carry event counts; click a node to trace its edges, then Replay to watch them again")
    return r, payload


def sankey(ctx) -> tuple[Report, dict]:
    norm = ctx["norm"]
    conns = [c for c, _ in Counter(e["connector"] for e in norm).most_common(3)]
    scens = [s for s, _ in Counter(e["scenario"] for e in norm).most_common(4)]
    dsts = [d for d, _ in Counter(e["dst_ip"] for e in norm).most_common(4)]
    layers = [{"name": "connector", "nodes": [{"id": f"c:{c}", "label": c} for c in conns]},
              {"name": "scenario", "nodes": [{"id": f"s:{s}", "label": s} for s in scens]},
              {"name": "destination", "nodes": [{"id": f"d:{d}", "label": d} for d in dsts]}]
    cs = Counter((e["connector"], e["scenario"]) for e in norm if e["connector"] in conns and e["scenario"] in scens)
    sd = Counter((e["scenario"], e["dst_ip"]) for e in norm if e["scenario"] in scens and e["dst_ip"] in dsts)
    links = ([{"source": f"c:{c}", "target": f"s:{s}", "value": n} for (c, s), n in cs.items() if n]
             + [{"source": f"s:{s}", "target": f"d:{d}", "value": n} for (s, d), n in sd.items() if n])
    payload = {"diagram": "sankey", "layers": layers, "links": links,
               "consolidated_skills": GROUPS["sankey"]["skills"]}
    r = base("sankey", [(len(layers), "layers", "left to right"),
                        (len(links), "ribbons", "proportional width"),
                        (len(GROUPS["sankey"]["skills"]), "skills", "consolidated")])
    r.sankey(layers, links, "Connector → scenario → destination ribbons",
             "Ribbon thickness is the number of log events on that path; click a ribbon for its exact count")
    return r, payload


def heatmap(ctx) -> tuple[Report, dict]:
    norm = ctx["norm"]
    rows = ["true_positive", "false_positive"]
    cols = [s for s, _ in Counter(e["scenario"] for e in norm).most_common(7)]
    cells = {(v, s): sum(1 for e in norm if e["verdict"] == v and e["scenario"] == s) for v in rows for s in cols}
    payload = {"diagram": "heatmap", "rows": rows, "cols": cols,
               "cells": {f"{r}|{c}": v for (r, c), v in cells.items()},
               "consolidated_skills": GROUPS["heatmap"]["skills"]}
    r = base("heatmap", [(len(rows), "verdict rows", "ground truth"),
                         (len(cols), "scenario columns", "top scenarios"),
                         (len(GROUPS["heatmap"]["skills"]), "skills", "consolidated")])
    r.heatmap(rows, cols, cells, "Verdict × scenario heatmap",
              "Cell intensity is event count; click a cell for its exact value")
    return r, payload


def timeline(ctx) -> tuple[Report, dict]:
    norm = sorted(ctx["norm"], key=lambda e: e["ts_ms"])
    buckets = [norm[i:i + 20] for i in range(0, min(100, len(norm)), 20)]
    items = []
    for i, b in enumerate(buckets, 1):
        c = Counter(e["scenario"] for e in b)
        items.append({"time": f"step {i:02d}", "title": c.most_common(1)[0][0],
                      "body": f"{len(b)} events · {len(c)} scenarios · top technique "
                              f"{Counter(e['technique'] for e in b).most_common(1)[0][0]}"})
    items.append({"time": "replay", "title": "Detonation replay available",
                  "body": "Use the Replay button to re-run the timeline animation; attested real sandbox telemetry "
                          "is ingested separately under results/real_sandbox/"})
    payload = {"diagram": "timeline", "items": items,
               "consolidated_skills": GROUPS["timeline"]["skills"]}
    r = base("timeline", [(len(items), "timeline steps", "ordered"),
                          (sum(len(b) for b in buckets), "events", "included"),
                          (len(GROUPS["timeline"]["skills"]), "skills", "consolidated")])
    r.timeline(items, "Incident sequence and detonation replay",
               "Each step is a time-ordered bucket of real log events; click a step to inspect it")
    return r, payload


BUILDERS = {"radar": radar, "linkage": linkage, "sankey": sankey, "heatmap": heatmap, "timeline": timeline}


def main() -> None:
    ap = argparse.ArgumentParser(description="Build consolidated diagram reports")
    ap.add_argument("--only", choices=ORDER, help="regenerate exactly one diagram family")
    args = ap.parse_args()
    order = [args.only] if args.only else ORDER
    ctx = report_views.context()
    index = {"version": 1, "mode": "five diagram families", "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "reports": [], "controls": ["Replay", "Focus diagrams", "Effects on/off", "Reset"]}
    for key in order:
        r, payload = BUILDERS[key](ctx)
        common(r, key, ctx)
        p = r.write(RESULTS / f"diagram-{key}.html")
        (RESULTS / f"diagram_{key}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        index["reports"].append({"type": key, "file": p.name, "title": GROUPS[key]["title"],
                                 "description": GROUPS[key]["description"],
                                 "skills": GROUPS[key]["skills"], "bytes": p.stat().st_size})
        print(f"ok  {key:<9} {p.name} · {len(GROUPS[key]['skills'])} skills")
    if not args.only:
        (RESULTS / "diagram_reports.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
        gallery([{"file": e["file"], "label": e["type"].upper(), "description": e["description"],
                  "category": "DIAGRAM"} for e in index["reports"]], RESULTS / "diagram_gallery.html")
    print(f"{len(index['reports'])} diagrams · {sum(len(x['skills']) for x in index['reports'])} skills consolidated")


if __name__ == "__main__":
    main()
