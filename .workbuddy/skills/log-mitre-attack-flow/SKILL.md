---
name: log-mitre-attack-flow
description: Build MITRE ATT&CK attack flows from log events: observed tactic sequence, technique matrix, severity split and weighted technique progression. Use when asked about ATT&CK flows, tactic chains or technique coverage.
---

# Mitre Attack Flow

## Purpose

Techniques from the mapped alerts are bucketed by tactic, ordered by first-seen event time, and joined into an animated progression graph using consecutive-technique transitions.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-mitre-attack-flow/scripts/render_mitre_flow.py
```

The script writes `results/log-mitre-attack-flow.html` (animated, diagram-driven HTML report) and
`results/log_mitre_attack_flow.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Techniques from the mapped alerts are bucketed by tactic, ordered by first-seen event time, and joined into an animated progression graph using consecutive-technique transitions. Read the guardrails before drawing conclusions.

## Guardrails

- Tactic/severity assignment is a static triage-priority table, not detection confidence. Report unmapped techniques as gaps.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
