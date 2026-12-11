#!/usr/bin/env python3
"""Chain correlation, 3D diagrams and a triage report into one reproducible run.

Invokes the sibling skills' scripts so the workflow stays in sync with their logic.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CORRELATE = ROOT / ".workbuddy/skills/fp-correlation-analyst/scripts/correlate.py"
DRAW = ROOT / ".workbuddy/skills/fp-3d-analysis-diagram/scripts/draw_3d.py"


def run(args: list[str]) -> str:
    proc = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)
    if proc.returncode:
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(map(str, args))}\n{proc.stdout}{proc.stderr}")
    return proc.stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="Full false-positive triage workflow")
    parser.add_argument("--threshold", type=float, default=4.0)
    parser.add_argument("--mask-context-rate", type=float, default=0.0)
    parser.add_argument("--diagrams", type=int, default=3, help="number of 3D diagrams to generate")
    parser.add_argument("--include-kept", action="store_true", help="also diagram one kept/suspicious alert")
    parser.add_argument("--output-dir", default="results")
    parser.add_argument("--base-url", default="http://43.173.160.204:8088")
    parser.add_argument("--user", default="mike")
    parser.add_argument("--input", help="offline /api/events JSON file instead of the live API")
    args = parser.parse_args()

    out = ROOT / args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    corr = out / "fp_correlation.json"
    cmd = [sys.executable, str(CORRELATE), "--threshold", str(args.threshold),
           "--mask-context-rate", str(args.mask_context_rate), "--output", str(corr),
           "--base-url", args.base_url, "--user", args.user]
    if args.input:
        cmd += ["--input", args.input]
    print(run(cmd))
    report = json.loads(corr.read_text(encoding="utf-8"))

    ruled = sorted([r for r in report["rulings"] if r["prediction"] == "false_positive"],
                   key=lambda r: (r["confidence"], r["score"]), reverse=True)
    kept = sorted([r for r in report["rulings"] if r["prediction"] == "true_positive"],
                  key=lambda r: r["score"], reverse=True)
    selected = ruled[:max(0, args.diagrams)]
    diagrams = []
    for index, ruling in enumerate(selected, 1):
        target = out / f"fp_3d_analysis_{index}.html"
        run([sys.executable, str(DRAW), "--input", str(corr), "--uid", ruling["uid"],
             "--output", str(target)])
        diagrams.append((ruling, target))
    if args.include_kept and kept:
        target = out / "fp_3d_analysis_kept.html"
        run([sys.executable, str(DRAW), "--input", str(corr), "--uid", kept[0]["uid"],
             "--output", str(target)])
        diagrams.append((kept[0], target))

    evaluation = report["summary"]["evaluation_only"]
    lines = [
        "# False-positive triage report", "",
        f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} · "
        f"source `{report.get('source', 'unknown')}` · threshold {report['threshold']}", "",
        "## Decision summary", "",
        f"- Events analysed: **{report['total']}**, signature groups: **{len(report['signatures'])}**",
        f"- Plausibly ruled out: **{report['summary']['ruled_out']}**; kept as suspicious: **{report['summary']['kept']}**",
        f"- Evaluation only (labels never used as features): precision **{evaluation['precision']}**, "
        f"recall **{evaluation['recall']}**, genuine wrongly ruled out **{evaluation['genuine_wrongly_ruled_out']}**",
        f"- Context-masked events: **{len(report['masked_context_uids'])}**; "
        f"correlation-driven rulings: **{sum(r['context_masked'] for r in ruled)}**", "",
        "## Correlation evidence", "",
        "| UID | Scenario | Score | Confidence | Peers | Context | Why plausibly ruled out |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in selected:
        why = r["benign_reason"] or ("inferred from correlated peers" if r["correlated_uids"] else "signal only")
        lines.append(f"| `{r['uid'][:28]}…` | {r['scenario']} | {r['score']} | {r['confidence']} | "
                     f"{len(r['correlated_uids'])} | {why[:70]} | {r['rationale'][:150]} |")
    lines += ["", "## 3D analysis diagrams", ""]
    for ruling, target in diagrams:
        lines.append(f"- [{target.name}]({target.name}) — `{ruling['uid']}` · {ruling['prediction']} · score {ruling['score']}")
    lines += ["", "## Method and limitations", "",
              "Rulings come from the deterministic expert system in `fp-correlation-analyst`: "
              "explicit benign context, correlated peers sharing `(action, technique)`, "
              "signature-group context density, allowlist language and MITRE risk. "
              "`verdict`, `ground_truth` and `labels.ground_truth` are excluded from features; "
              "the evaluation block is dataset validation only.",
              "",
              "A ruling is a prioritization decision, not proof of innocence. Alerts sharing a "
              "signature with benign twins must not inherit their explanation without a shared "
              "entity or context peer; keep such alerts when evidence is thin. Diagrams are "
              "snapshots of this correlation report and must be regenerated after a new run.", ""]
    report_path = out / "fp_triage_report.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    (out / "fp_triage_summary.json").write_text(json.dumps({
        "correlation": str(corr), "report": str(report_path),
        "ruled_out": report["summary"]["ruled_out"], "kept": report["summary"]["kept"],
        "evaluation_only": evaluation,
        "diagrams": [str(t) for _, t in diagrams]}, indent=2) + "\n", encoding="utf-8")
    print(f"diagrams: {len(diagrams)} · report: {report_path}")


if __name__ == "__main__":
    main()
