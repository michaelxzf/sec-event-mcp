---
name: log-false-positive-checkup
description: False-positive analysis checkup: confusion matrix, precision/recall/F1, benign-context coverage and evidence-weighted ruling rationales. Use when asked to check false-positive rulings or triage quality.
---

# False Positive Checkup

## Purpose

Deterministic rulings are compared with the evaluation labels, the confusion matrix and metrics are computed, and documented benign reasons are ranked.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-false-positive-checkup/scripts/render_fp_checkup.py
```

The script writes `results/log-false-positive-checkup.html` (animated, diagram-driven HTML report) and
`results/log_false_positive_checkup.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Deterministic rulings are compared with the evaluation labels, the confusion matrix and metrics are computed, and documented benign reasons are ranked. Read the guardrails before drawing conclusions.

## Guardrails

- Precision/recall are validation-only for this seeded dataset. Ground truth is used only for evaluation, never as a feature.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
