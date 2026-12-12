---
name: fp-triage-workflow
description: Orchestrate end-to-end false-positive triage by fetching alerts, correlating evidence, generating interactive 3D rationale diagrams and writing a reproducible triage report. This skill should be used when asked for a complete triage run, a false-positive analysis report, a batch of correlation diagrams, or a workflow combining fp-correlation-analyst and fp-3d-analysis-diagram.
---

# False-Positive Triage Workflow

## Purpose

Chain the two specialist skills into one reproducible pipeline: fetch the alert
set, compute evidence-weighted rulings, draw interactive 3D explanations for the
strongest rulings (and optionally a kept/suspicious alert for contrast), then emit
a Markdown report with the decision summary, evaluation metrics, correlation
evidence and diagram links.

## When to use

For "run the whole triage", "produce a false-positive report with diagrams",
"show me why these alerts were ruled out", or any request that needs both
correlation results and visual explanations rather than a single skill in
isolation.

## Workflow

1. To run the complete chain from the repository root:

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 \
  .workbuddy/skills/fp-triage-workflow/scripts/triage.py \
  --diagrams 3 --include-kept
```

   The password comes from the environment (or the VM-only `config/web.auth.env`);
   never hardcode it. For offline runs add `--input <saved /api/events JSON>`.
2. To choose an operating point, pass `--threshold` (default 4.0, conservative)
   and `--mask-context-rate` for the context-sparse ablation. The orchestrator
   forwards these to the correlation script so report, diagrams and metrics stay
   consistent.
3. To read the outputs, open `results/fp_triage_report.md` for the narrative and
   `results/fp_triage_summary.json` for machine-readable paths. Detailed evidence
   lives in `results/fp_correlation.json`; each `fp_3d_analysis_N.html` is a
   standalone interactive diagram. To display them, serve the directory with
   `python3 -m http.server 8931 --directory results`.
4. To answer a follow-up about one alert, use `--diagrams 0` to skip diagram
   generation and read its ruling from `fp_correlation.json`, or invoke
   `fp-3d-analysis-diagram` with `--uid` for its visual explanation.
5. To report the outcome, lead with the decision summary, then the evaluation
   metrics labelled as validation-only, then the correlation evidence for the
   strongest rulings, then the diagram links and the residual-risk caveat.

## Report structure

See `references/report-template.md` for the exact sections and wording rules.
Generated reports always include: source and threshold, events/signatures,
ruled-out/kept counts, precision/recall/wrongly-ruled-out, context-masked and
correlation-driven counts, a per-ruling evidence table, diagram links, and a
method/limitations section.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/fp-triage-workflow.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Do not recompute rulings by hand; reuse `fp_correlation.json` so every number in
  the report, the diagram payloads and the answer agree.
- Ground-truth labels are for evaluation only; never cite them as evidence for a
  ruling.
- State residual risk: rulings prioritize investigation, they do not prove an
  alert benign. When context is masked or inferred, describe the finding as
  correlation-driven and lower-confidence.
