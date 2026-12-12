#!/usr/bin/env python3
"""Regenerate every skill and every HTML report in one offline, credential-free run.

Order: flow engine -> ten stage skills -> expert skills (correlation, 3D diagrams,
triage workflow) -> one animated HTML report per installed skill -> gallery + index
-> coverage and content assertions.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sec_event_mcp import logflow, report_views, threat_refs  # noqa: E402

SKILLS = ROOT / ".workbuddy" / "skills"
RESULTS = ROOT / "results"
BAD_TOKENS = ("undefined", "NaN", "/*__DATA__*/", "TODO", "FIXME")


def run(args: list[str], label: str) -> None:
    proc = subprocess.run([sys.executable] + args, cwd=ROOT, text=True, capture_output=True, check=False)
    if proc.returncode:
        raise SystemExit(f"FAILED {label}: {' '.join(args)}\n{proc.stdout}\n{proc.stderr}")
    print(f"  ok  {label}")


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    print("1/6 flow engine")
    run(["-m", "sec_event_mcp.logflow", "--output", "results/logflow.json"], "logflow.json")

    print("2/6 ten flow stage skills")
    for spec in logflow.STAGES:
        script = SKILLS / spec["skill"] / "scripts" / ("draw_flow.py" if spec["stage"] == "flow_diagram" else "run_stage.py")
        run([str(script.relative_to(ROOT))], spec["skill"])

    print("3/6 expert skills")
    items, _ = logflow.load_events(data_dir=str(ROOT / "data"))
    offline = RESULTS / "offline_events.json"
    offline.write_text(json.dumps({"items": items}) + "\n", encoding="utf-8")
    run([".workbuddy/skills/fp-correlation-analyst/scripts/correlate.py", "--source", "local",
         "--output", "results/fp_correlation.json"], "fp-correlation-analyst")
    run([".workbuddy/skills/fp-triage-workflow/scripts/triage.py", "--input", "results/offline_events.json",
         "--output-dir", "results"], "fp-triage-workflow (includes fp-3d-analysis-diagram)")

    print("4/6 every skill's own HTML script")
    for slug in ["cls-ui-telemetry"] + report_views.ANALYSIS_SKILLS:
        script = next((SKILLS / slug / "scripts").glob("*.py"))
        run([str(script.relative_to(ROOT))], slug)

    print("5/6 all HTML reports, gallery and index")
    entries = report_views.build_all()
    print(f"  ok  {len(entries)} reports + gallery.html + html_index.json")

    print("6/6 coverage and content checks")
    installed = sorted(p.name for p in SKILLS.iterdir() if p.is_dir())
    missing = [s for s in installed if not (RESULTS / f"{s}.html").exists()]
    assert not missing, f"skills without HTML: {missing}"
    index = json.loads((RESULTS / "html_index.json").read_text(encoding="utf-8"))
    assert index["skill_count"] == len(installed), (index["skill_count"], len(installed))
    for name in installed:
        text = (RESULTS / f"{name}.html").read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in text and "Analysis flow" in text, f"{name}: missing flow/docs"
        assert 'class="card ref"' in text and "https://" in text, f"{name}: missing internet references"
        assert not [t for t in BAD_TOKENS if t in text], f"{name}: placeholder token found"
    risks = json.loads((RESULTS / "log_ai_security_analysis.json").read_text(encoding="utf-8"))
    binaries = json.loads((RESULTS / "log_sandbox_binary_analysis.json").read_text(encoding="utf-8"))
    cat = threat_refs.CATALOG
    assert all(x["references"] for x in risks["risk_items"]), "risk items without internet references"
    assert all(p["references"] and p["reference_data"] for p in binaries["profiles"]), \
        "binary profiles without internet reference data"
    assert len(cat["sources"]) == cat["source_count"]
    assert all(ids for ids in cat["technique_map"].values()), "unmapped technique"
    assert all(ids for ids in cat["scenario_map"].values()), "unmapped scenario"
    print(f"  ok  {len(risks['risk_items'])} risk items and {len(binaries['profiles'])} binary profiles cited")
    assert (RESULTS / "gallery.html").exists()
    print(f"  ok  {len(installed)} installed skills / {len(installed)} HTML reports")
    print(f"gallery: {RESULTS / 'gallery.html'}")


if __name__ == "__main__":
    main()
