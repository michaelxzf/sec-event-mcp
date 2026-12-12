---
name: log-attack-path-graph
description: Draw a weighted attack path graph from logs: source IP to host to identity to technique, with path frequency and entity leaderboards. Use when asked about attack paths or entity relationships.
---

# Attack Path Graph

## Purpose

Top entities are extracted from canonical fields, co-occurrence edges are counted per event row, and four-hop paths are ranked.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-attack-path-graph/scripts/render_attack_path.py
```

The script writes `results/log-attack-path-graph.html` (animated, diagram-driven HTML report) and
`results/log_attack_path_graph.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Top entities are extracted from canonical fields, co-occurrence edges are counted per event row, and four-hop paths are ranked. Read the guardrails before drawing conclusions.

## Guardrails

- Edges are co-occurrence counts, not proof of causal lateral movement. Use the timeline and correlation skills for ordered chains.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
