---
name: log-hourly-high-relevance
description: Generate hourly analysis reports and task specs only when log content is highly related: weighted relevance gate, per-hour analysis flows and hourly prompt specs. Use when asked for hourly generation or highly related log content.
---

# Hourly High Relevance

## Purpose

Hour buckets are scored on high-risk, benign-context, related-signature and external-destination signals. Qualifying hours receive a full ingest-to-generate analysis flow and an hourly task spec.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-hourly-high-relevance/scripts/render_hourly.py
```

The script writes `results/log-hourly-high-relevance.html` (animated, diagram-driven HTML report) and
`results/log_hourly_high_relevance.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Hour buckets are scored on high-risk, benign-context, related-signature and external-destination signals. Read the guardrails before drawing conclusions.

## Guardrails

- Specs in results/hourly_task_prompts.json are for manual creation; this skill does not create WorkBuddy automations.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
