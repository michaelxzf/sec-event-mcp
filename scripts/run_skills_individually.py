#!/usr/bin/env python3
"""Rerun every installed skill individually and build a WorkBuddy demo board.

Each skill is invoked through its own script in its own process (not through
regenerate_all.py), with its result recorded: exit code, duration, stdout, the
HTML report it produces and the WorkBuddy skill-store path it was installed to.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sec_event_mcp import logflow, report_views, threat_refs  # noqa: E402
from sec_event_mcp.html_report import RESULTS, Report  # noqa: E402

SKILLS = ROOT / ".workbuddy" / "skills"
WB_SKILLS = Path.home() / ".workbuddy" / "skills"


def runs() -> list[dict]:
    out = []
    for spec in logflow.STAGES:
        slug = spec["skill"]
        name = "draw_flow.py" if spec["stage"] == "flow_diagram" else "run_stage.py"
        out.append({"skill": slug, "category": "FLOW STAGE",
                    "script": f".workbuddy/skills/{slug}/scripts/{name}", "args": []})
    out += [
        {"skill": "fp-correlation-analyst", "category": "EXPERT",
         "script": ".workbuddy/skills/fp-correlation-analyst/scripts/correlate.py",
         "args": ["--source", "local", "--output", "results/fp_correlation.json"]},
        {"skill": "fp-3d-analysis-diagram", "category": "EXPERT",
         "script": ".workbuddy/skills/fp-3d-analysis-diagram/scripts/draw_3d.py",
         "args": ["--input", "results/fp_correlation.json", "--output", "results/fp_3d_analysis.html"]},
        {"skill": "fp-triage-workflow", "category": "EXPERT",
         "script": ".workbuddy/skills/fp-triage-workflow/scripts/triage.py",
         "args": ["--input", "results/offline_events.json", "--output-dir", "results"]},
        {"skill": "cls-ui-telemetry", "category": "EXPERT",
         "script": ".workbuddy/skills/cls-ui-telemetry/scripts/render_html.py", "args": []},
    ]
    for slug in report_views.ANALYSIS_SKILLS:
        script = next((SKILLS / slug / "scripts").glob("*.py"))
        out.append({"skill": slug, "category": report_views.category(slug),
                    "script": str(script.relative_to(ROOT)), "args": []})
    return out


def board(records: list[dict], elapsed_ms: float) -> dict:
    passed = sum(1 for r in records if r["exit"] == 0)
    html_ok = sum(1 for r in records if r["html_exists"])
    installed = sum(1 for r in records if r["workbuddy_installed"])
    payload = {"version": 1, "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "mode": "individual skill invocation", "runs": records,
               "summary": {"skills": len(records), "passed": passed, "html_reports": html_ok,
                           "workbuddy_installed": installed, "total_ms": round(elapsed_ms, 1)},
               "workbuddy_skill_store": str(WB_SKILLS),
               "board": "results/workbuddy_skill_runs.html"}
    (RESULTS / "workbuddy_skill_runs.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    lines = ["# Individual skill reruns · WorkBuddy demonstration", "",
             f"{passed}/{len(records)} skills passed · {html_ok} HTML reports · {installed} installed in "
             f"`{WB_SKILLS}`", "",
             "| # | Skill | Category | Script | Result | Duration | HTML report |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for i, r in enumerate(records, 1):
        lines.append(f"| {i} | `{r['skill']}` | {r['category']} | `{r['script']}` | "
                     f"{'PASS' if r['exit'] == 0 else 'FAIL'} | {r['duration_ms']} ms | "
                     f"`{r['html']}` |")
    (RESULTS / "workbuddy_skill_runs.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    r = Report("workbuddy_skill_runs", "Individual skill reruns · WorkBuddy demonstration",
               "Every skill invoked separately through its own script, with the resulting HTML report",
               skill="workbuddy-skill-runs", badges=[("WORKBUDDY", "b"), ("INDIVIDUAL RUNS", "v")],
               kpis=[(len(records), "skills invoked", "one process each"),
                     (passed, "passed", "exit code 0"),
                     (html_ok, "HTML reports", "one per skill"),
                     (round(elapsed_ms / 1000, 1), "seconds", "total run time")])
    r.flow([{"title": "WorkBuddy skill store", "metric": f"{installed} skills", "detail": str(WB_SKILLS)},
            {"title": "Individual invocation", "metric": f"{len(records)} processes", "detail": "one script per skill"},
            {"title": "Result capture", "metric": "exit + stdout", "detail": "duration and artifacts"},
            {"title": "HTML renderer", "metric": f"{html_ok} reports", "detail": "sec_event_mcp/html_report.py"},
            {"title": "Demo board", "metric": "this report", "detail": "results/workbuddy_skill_runs.html"}],
           "Demonstration flow", "Each step is recorded in results/workbuddy_skill_runs.json")
    r.bars([{"label": x["skill"], "value": x["duration_ms"], "detail": x} for x in records],
           "Run duration by skill", "Wall time in milliseconds for each individual invocation", unit=" ms", tone="v")
    r.table(["#", "Skill", "Category", "Result", "Duration", "HTML report", "WorkBuddy installed"],
            [[i, x["skill"], x["category"], "PASS" if x["exit"] == 0 else "FAIL",
              f"{x['duration_ms']} ms", x["html"], "yes" if x["workbuddy_installed"] else "no"]
             for i, x in enumerate(records, 1)], "Per-skill run results",
            "Each row corresponds to one separate skill invocation")
    r.cards([{"title": x["skill"], "meta": f"{x['category']} · {x['duration_ms']} ms",
              "body": (x["stdout_tail"][:150] or "no stdout"), "tag": x["html"].split("/")[-1],
              "tone": "violet" if x["html_exists"] else "red",
              "script": x["script"], "exit": x["exit"], "html": x["html"]} for x in records],
            "Skill result cards", "Click a card for its full invocation record and stdout")
    r.checks([{"status": "PASS" if passed == len(records) else "FAIL", "text": f"{passed}/{len(records)} individual invocations exited 0"},
              {"status": "PASS" if html_ok == len(records) else "FAIL", "text": f"{html_ok}/{len(records)} HTML reports present"},
              {"status": "PASS" if installed == len(records) else "FAIL", "text": f"{installed}/{len(records)} skills installed in the WorkBuddy skill store"},
              {"status": "OK", "text": "Each skill runs its own script; HTML rendering is centralized for consistent reports"}],
             "Demonstration checks")
    r.references(threat_refs.for_risk("scoring")[:4], "Internet reference data",
                 "Risk-assessment references used by the underlying analyses")
    r.json(payload)
    r.write(RESULTS / "workbuddy_skill_runs.html")
    return payload


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    offline = RESULTS / "offline_events.json"
    if not offline.exists():
        items, _ = logflow.load_events(data_dir=str(ROOT / "data"))
        offline.write_text(json.dumps({"items": items}) + "\n", encoding="utf-8")
    sequence = runs()
    records, started = [], time.perf_counter()
    for i, run in enumerate(sequence, 1):
        t0 = time.perf_counter()
        proc = subprocess.run([sys.executable, run["script"], *run["args"]], cwd=ROOT,
                              text=True, capture_output=True, check=False)
        duration = round((time.perf_counter() - t0) * 1000, 1)
        html = f"results/{run['skill']}.html"
        records.append({**run, "exit": proc.returncode, "duration_ms": duration,
                        "stdout_tail": proc.stdout.strip()[-400:], "stderr_tail": proc.stderr.strip()[-300:],
                        "html": html, "html_exists": (ROOT / html).exists(),
                        "html_bytes": (ROOT / html).stat().st_size if (ROOT / html).exists() else 0,
                        "workbuddy_installed": (WB_SKILLS / run["skill"] / "SKILL.md").exists(),
                        "workbuddy_skill_path": str(WB_SKILLS / run["skill"]),
                        "invoked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        print(f"{i:02d}/{len(sequence)} {run['skill']:<30} exit={proc.returncode} {duration:7.1f} ms")
    report_views.build_all()
    for rec in records:
        p = ROOT / rec["html"]
        rec["html_exists"] = p.exists()
        rec["html_bytes"] = p.stat().st_size if p.exists() else 0
    payload = board(records, (time.perf_counter() - started) * 1000)
    s = payload["summary"]
    print(f"summary: {s['passed']}/{s['skills']} passed · {s['html_reports']} HTML · "
          f"{s['workbuddy_installed']} in WorkBuddy · {s['total_ms']} ms")
    print(f"board: {RESULTS / 'workbuddy_skill_runs.html'}")


if __name__ == "__main__":
    main()
