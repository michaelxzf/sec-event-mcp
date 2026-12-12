#!/usr/bin/env python3
"""Build the stage walkthrough event set and WorkBuddy individual-task prompts.

Reads the regenerated ten-stage flow outputs plus the real normalized event
dataset, then emits:
  results/flow_walkthrough.json          stage -> curated real events + expected output
  results/flow_walkthrough_events.jsonl deduplicated walkthrough event set
  results/workbuddy_task_prompts.json   10 individual task specs
  results/workbuddy_task_prompts.md     human-readable catalog
  results/workbuddy_task_prompts.html   browsable catalog

All event uids and metrics come from the data; nothing is invented.
"""
import html
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sec_event_mcp import logflow  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
SKILLS = ROOT / ".workbuddy" / "skills"
MANIFEST = json.loads((SKILLS / "flow-manifest.json").read_text())
STAGES = MANIFEST["stages"]
FLOW = json.loads((RESULTS / "logflow.json").read_text())
OUT = FLOW["outputs"]

EVENTS = []
for path in sorted((ROOT / "data").glob("*/events.jsonl")):
    for line in path.read_text().splitlines():
        if line.strip():
            EVENTS.append(json.loads(line))
NORM = [logflow.normalize(e) for e in EVENTS]
BY_UID = {e["uid"]: e for e in NORM}
FIELDS = ("uid", "connector", "scenario", "verdict", "action", "technique",
          "src_ip", "dst_ip", "user", "host", "message", "benign_reason", "generated_at")


def event(uid, reason):
    e = BY_UID.get(uid)
    if not e:
        return None
    return {**{k: e.get(k, "") for k in FIELDS}, "why": reason}


def events(uids, reason):
    return [r for uid in uids if (r := event(uid, reason))]


def first(pred, n=1):
    return [e["uid"] for e in NORM if pred(e)][:n]


def pick_stage_events(stage):
    o = OUT[stage]
    if stage == "ingest_inventory":
        return [event(next(e["uid"] for e in NORM if e["connector"] == c),
                      f"Representative {c} source for the ingestion map")
                for c in o["by_connector"]]
    if stage == "schema_normalization":
        seen, out = set(), []
        for e in NORM:
            model = e.get("cim_model", "")
            if model and model not in seen:
                seen.add(model)
                out.append(event(e["uid"], f"Native {e['connector']} document folded into CIM model {model}"))
            if len(out) == 4:
                break
        return out
    if stage == "quality_audit":
        return events(first(lambda e: e["benign_reason"]), "Field with legitimately sparse benign_reason context") + \
               events(first(lambda e: not e["benign_reason"]), "Complete core canonical fields") + \
               events(first(lambda e: e["uid"] == NORM[-1]["uid"]), "Latest timestamp in the quality window")
    if stage == "correlation_engine":
        sig = o["top_signatures"][0]["signature"]
        action, technique = sig.split("/")
        group = [e for e in NORM if e["action"] == action and e["technique"] == technique]
        genuine = [e["uid"] for e in group if e["verdict"] == "true_positive"][:2]
        benign = [e["uid"] for e in group if e["verdict"] == "false_positive"][:1]
        cross = [e["uid"] for e in group if e["connector"] not in
                 {BY_UID[u]["connector"] for u in genuine}][:1]
        return events(genuine, f"Genuine member of the largest signature cluster {sig}") + \
               events(benign, f"Benign twin in {sig} carrying analyst context") + \
               events(cross, f"Cross-connector corroboration for {sig}")
    if stage == "false_positive_filter":
        ruling = o["top_rulings"][0]
        return events([ruling["uid"]], "Top evidence-weighted ruled-out alert") + \
               events(ruling["correlated_uids"][:1], "Correlated peer supplying the ruling rationale")
    if stage == "anomaly_baseline":
        sig = o["signature_outliers"][0]["signature"]
        action, technique = sig.split("/")
        return events([e["uid"] for e in NORM
                       if e["action"] == action and e["technique"] == technique][:3],
                      f"Member of signature-frequency outlier {sig} (|z| >= 2)")
    if stage == "mitre_mapping":
        out = []
        for tech in o["high_risk_techniques"][:4]:
            out += events(first(lambda e, t=tech: e["technique"] == t),
                          f"High-risk technique {tech} -> {o['tactic_table'].get(tech, 'Unmapped')}")
        return out
    if stage == "incident_timeline":
        return events([n["uid"] for n in o["notable"][:3]],
                      "Notable high-risk event in the ordered phase narrative")
    if stage == "metrics_dashboard":
        return events(first(lambda e: e["verdict"] == "false_positive"), "False-positive KPI contributor") + \
               events(first(lambda e: e["verdict"] == "true_positive"), "Genuine KPI contributor") + \
               events(first(lambda e: e["technique"] in OUT["mitre_mapping"]["high_risk_techniques"]),
                      "High-risk technique feeding the tactics KPI")
    if stage == "flow_diagram":
        return events([e["uid"] for e in NORM[:3]],
                      "End-to-end lineage example shown in the final flow diagram")
    return []


METRICS = {
    "ingest_inventory": ["total", "by_connector", "by_format", "by_splunk_index", "sources", "source_used"],
    "schema_normalization": ["canonical_fields", "coverage", "datadog_standard_attributes",
                             "splunk_cim_models", "native_field_counts"],
    "quality_audit": ["total", "duplicate_uids", "out_of_order_pairs", "quality_score",
                      "max_gap_seconds", "median_gap_seconds", "completeness", "cardinality"],
    "correlation_engine": ["signature_groups", "entity_groups", "cross_source_groups",
                           "top_signatures", "top_entities"],
    "false_positive_filter": ["threshold", "ruled_out", "kept", "evaluation_only", "top_rulings"],
    "anomaly_baseline": ["bucket_minutes", "buckets", "mean_per_bucket", "pstdev",
                         "time_outliers", "signature_outliers", "timeline"],
    "mitre_mapping": ["techniques", "by_technique", "by_tactic", "high_risk_techniques",
                      "high_risk_events", "severity", "tactic_table"],
    "incident_timeline": ["phases", "timeline", "notable"],
    "metrics_dashboard": ["kpis", "datadog_widgets", "splunk_queries"],
    "flow_diagram": ["stages", "mode", "layout"],
}

REPORT = {
    "ingest_inventory": "total events, per-connector counts, native formats, Splunk indexes, documented sources and source_used",
    "schema_normalization": "canonical field count, coverage gaps, dd.* standard attributes, CIM model split and native field counts",
    "quality_audit": "quality score, duplicate uids, out-of-order pairs, max/median gap, completeness and cardinality",
    "correlation_engine": "signature/entity/cross-source groups plus top signatures and their benign-context ratio",
    "false_positive_filter": "threshold, ruled_out, kept, validation-only precision/recall and the top ruling rationales",
    "anomaly_baseline": "bucket count, mean, population stdev, time outliers and signature outliers with z-scores",
    "mitre_mapping": "technique and tactic counts, high-risk techniques/events and severity labels",
    "incident_timeline": "phases, per-phase counts and ruled-out totals, and notable high-risk events",
    "metrics_dashboard": "the KPI set, Datadog widget specs and equivalent Splunk SPL queries",
    "flow_diagram": "the ten stages in order, mode, layout and the generated diagram file",
}

GUARD = "Use uid as the unique event ID; cursor_id is the per-connector MCP poll cursor, not an ID. " \
        "Never print credentials. If results are missing or the panel is unreachable, stop with a one-line note."


def task_spec(spec, ev, expected):
    order, skill, stage = spec["order"], spec["skill"], spec["stage"]
    stage_file = f"results/logflow_{stage}.json" if stage != "flow_diagram" else "results/logflow_diagram.html"
    stage_script = f"python3 .workbuddy/skills/{skill}/scripts/" + \
                   ("draw_flow.py" if stage == "flow_diagram" else "run_stage.py")
    example = ", ".join(e["uid"] for e in ev[:2])
    minute = (order - 1) * 5
    prompt = (
        f"Using the {skill} skill, run stage {order} of the ordered log-analysis flow "
        f"({spec['title']}) for sec-event-mcp in {ROOT}. "
        f"First run `python3 -m sec_event_mcp.logflow --output results/logflow.json`, then "
        f"`python3 scripts/build_flow_walkthrough.py`, then `{stage_script}`. "
        f"Read {stage_file} and the stage {order} entry of results/flow_walkthrough.json. "
        f"Open results/{skill}.html for the animated, diagram-driven report of this stage. "
        f"Report {REPORT[stage]}. Walk the stage with 2-3 concrete uid examples from the curated "
        f"walkthrough events (for example {example}) and finish with the stage highlight: {expected['highlight']}. "
        f"{GUARD}"
    )
    return {
        "name": f"flow-{order:02d}-{skill}",
        "order": order,
        "skill": skill,
        "stage": stage,
        "skills": [skill],
        "cwds": [str(ROOT)],
        "status": "ACTIVE",
        "scheduleType": "recurring",
        "rrule": f"FREQ=DAILY;INTERVAL=1;BYHOUR=10;BYMINUTE={minute}",
        "prompt": prompt,
        "stage_file": stage_file,
        "stage_script": stage_script,
        "report_fields": METRICS[stage],
        "walkthrough_event_count": len(ev),
    }


def expected_for(spec):
    stage = spec["stage"]
    o = OUT[stage]
    metrics = {}
    for key in METRICS[stage]:
        value = o.get(key)
        if isinstance(value, list) and len(value) > 3:
            value = f"{len(value)} items"
        elif isinstance(value, dict) and len(value) > 6:
            value = f"{len(value)} keys: {', '.join(list(value)[:5])}…"
        metrics[key] = value
    return {
        "highlight": OUT["flow_diagram"]["stages"][spec["order"] - 1]["highlight"],
        "output_file": f"results/logflow_{stage}.json" if stage != "flow_diagram" else "results/logflow_diagram.html",
        "metrics": metrics,
    }


def write_catalog(walkthrough, tasks):
    lines = ["# WorkBuddy individual task prompts · ordered log-analysis flow", "",
             "Ten individual automation tasks, one per skill/stage. Each uses the stage skill, "
             "the regenerated flow outputs and the curated walkthrough events.", "",
             "| # | Task name | Skill | Schedule (rrule) | Walkthrough events |",
             "| --- | --- | --- | --- | --- |"]
    for t in tasks:
        lines.append(f"| {t['order']} | `{t['name']}` | `{t['skill']}` | `{t['rrule']}` | {t['walkthrough_event_count']} |")
    lines += ["", f"cwds for every task: `{ROOT}`; status `ACTIVE`; skills field `[<skill>]`.", "",
              "## Full prompts", ""]
    for t in tasks:
        lines += [f"### {t['order']}. {t['name']}", "", t["prompt"], ""]
    (RESULTS / "workbuddy_task_prompts.md").write_text("\n".join(lines) + "\n")

    cards = []
    for t, w in zip(tasks, walkthrough):
        ev = "".join(
            f"<li><code>{html.escape(e['uid'])}</code> · {html.escape(e['connector'])} / "
            f"{html.escape(e['scenario'])} — {html.escape(e['why'])}</li>" for e in w["events"])
        cards.append(f'''<section><h2>{t['order']:02d} · {html.escape(t['name'])}</h2>
<p class="meta"><b>Skill:</b> <code>{html.escape(t['skill'])}</code> · <b>Schedule:</b> <code>{html.escape(t['rrule'])}</code> · <b>Status:</b> ACTIVE · <b>Events:</b> {t['walkthrough_event_count']}</p>
<p class="meta"><b>cwds:</b> <code>{html.escape(t['cwds'][0])}</code> · <b>skills:</b> <code>{html.escape(t['skill'])}</code></p>
<pre>{html.escape(t['prompt'])}</pre>
<p class="meta"><b>Expected:</b> {html.escape(w['expected']['highlight'])} · <code>{html.escape(w['expected']['output_file'])}</code></p>
<p class="meta"><b>Walkthrough events</b></p><ul>{ev}</ul></section>''')
    page = f'''<!doctype html><html><head><meta charset="utf-8"><title>WorkBuddy task prompts · flow walkthrough</title>
<style>body{{margin:0;background:#0B1721;color:#F2F7FA;font-family:Calibri,Arial,sans-serif}}
header{{padding:26px 36px;background:#142A38;border-bottom:1px solid #2C4A5C}}
h1{{margin:0 0 6px;font:26px "Trebuchet MS",sans-serif}} header p{{margin:0;color:#A8C2D2;font-size:14px}}
a{{color:#00D8A6}} main{{padding:22px 36px 60px}}
section{{background:#142A38;border:1px solid #2C4A5C;border-radius:10px;padding:18px 22px;margin:0 0 20px}}
h2{{font:20px "Trebuchet MS",sans-serif;margin:0 0 10px;color:#00D8A6}}
.meta{{font-size:12px;color:#A8C2D2;line-height:1.6}} code{{font-family:Consolas,monospace;color:#FFB84D}}
pre{{white-space:pre-wrap;background:#0B1721;border:1px solid #2C4A5C;border-radius:8px;padding:14px;font:12px/1.6 Consolas,monospace;color:#F2F7FA}}
ul{{font-size:12.5px;color:#A8C2D2;line-height:1.7}} nav a{{margin-right:18px}}</style></head><body>
<header><h1>WorkBuddy individual task prompts</h1><p>10 tasks · one per ordered flow skill · curated real events from results/flow_walkthrough.json</p>
<nav><a href="/">Deck gallery</a><a href="/skills.html">Skill list</a><a href="/tasks.md">Markdown catalog</a></nav></header>
<main>{''.join(cards)}</main></body></html>'''
    (RESULTS / "workbuddy_task_prompts.html").write_text(page)


def main():
    walkthrough, tasks = [], []
    for spec in STAGES:
        ev = [e for e in pick_stage_events(spec["stage"]) if e]
        expected = expected_for(spec)
        walkthrough.append({
            "order": spec["order"], "skill": spec["skill"], "stage": spec["stage"],
            "title": spec["title"], "input": OUT["flow_diagram"]["stages"][spec["order"] - 1]["input"],
            "output": OUT["flow_diagram"]["stages"][spec["order"] - 1]["output"],
            "required_fields": list(FIELDS[:-1]),
            "events": ev, "expected": expected,
        })
        tasks.append(task_spec(spec, ev, expected))
    (RESULTS / "flow_walkthrough.json").write_text(json.dumps({
        "mode": "flow", "version": "1.0", "source": FLOW["source"],
        "generated_at": FLOW["generated_at"], "event_count": len(EVENTS),
        "stages": walkthrough}, indent=2) + "\n")
    seen, rows = set(), []
    for w in walkthrough:
        for e in w["events"]:
            if e["uid"] not in seen:
                seen.add(e["uid"])
                rows.append({**{k: v for k, v in e.items() if k != "why"},
                             "stage": w["order"], "why": e["why"]})
    (RESULTS / "flow_walkthrough_events.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    (RESULTS / "workbuddy_task_prompts.json").write_text(json.dumps({
        "version": "1.0", "cwd": str(ROOT), "tasks": tasks}, indent=2) + "\n")
    write_catalog(walkthrough, tasks)
    print(f"events: {len(EVENTS)} real · {len(seen)} curated walkthrough events")
    for w, t in zip(walkthrough, tasks):
        print(f"  {w['order']:2d}. {w['skill']:<28} {len(w['events']):2d} events · {t['name']}")
    print(f"catalog: {RESULTS / 'workbuddy_task_prompts.html'}")


if __name__ == "__main__":
    main()
