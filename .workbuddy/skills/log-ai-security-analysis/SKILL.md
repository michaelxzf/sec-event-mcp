---
name: log-ai-security-analysis
description: AI-assisted security analysis of logs: deterministic clustering, explainable risk scoring, machine-speed signal families and the AI/LLM threat-surface mapping. Use when asked for AI-related security analysis from logs.
---

# Ai Security Analysis

## Purpose

Events are clustered by scenario and technique, scored with transparent weighted features, summarized into AI-relevant signal families, and mapped to an AI/LLM threat-surface checklist.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-ai-security-analysis/scripts/render_ai_security.py
```

The script writes `results/log-ai-security-analysis.html` (animated, diagram-driven HTML report) and
`results/log_ai_security_analysis.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Events are clustered by scenario and technique, scored with transparent weighted features, summarized into AI-relevant signal families, and mapped to an AI/LLM threat-surface checklist. Read the guardrails before drawing conclusions.

## Guardrails

- No model or API calls are made; the narrative is generated from counted data. Ground-truth labels are never used as features.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
