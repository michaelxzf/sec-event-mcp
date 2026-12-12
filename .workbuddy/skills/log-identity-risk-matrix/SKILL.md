---
name: log-identity-risk-matrix
description: Build an identity and host risk matrix: user by host heatmap, user/host rankings and a tactic radar for top identities. Use when asked about identity risk or host exposure.
---

# Identity Risk Matrix

## Purpose

Genuine-alert labels are used descriptively to fill the user-by-host matrix; rankings and per-identity tactic profiles are drawn from the same canonical events.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-identity-risk-matrix/scripts/render_identity_risk.py
```

The script writes `results/log-identity-risk-matrix.html` (animated, diagram-driven HTML report) and
`results/log_identity_risk_matrix.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Genuine-alert labels are used descriptively to fill the user-by-host matrix; rankings and per-identity tactic profiles are drawn from the same canonical events. Read the guardrails before drawing conclusions.

## Guardrails

- true_positive is an evaluation label used only for describing the distribution, never as a detection feature.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
