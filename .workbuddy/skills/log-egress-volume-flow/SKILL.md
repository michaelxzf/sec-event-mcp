---
name: log-egress-volume-flow
description: Visualize egress volume as proportional connector to scenario to destination ribbons with top transfers. Use when asked about data volume, exfiltration or egress flows.
---

# Egress Volume Flow

## Purpose

Byte-volume fields are extracted from native Elastic and Splunk documents, rolled up by connector, scenario and destination, and rendered as proportional Sankey ribbons.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-egress-volume-flow/scripts/render_egress_volume.py
```

The script writes `results/log-egress-volume-flow.html` (animated, diagram-driven HTML report) and
`results/log_egress_volume_flow.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.

## Interpretation

Byte-volume fields are extracted from native Elastic and Splunk documents, rolled up by connector, scenario and destination, and rendered as proportional Sankey ribbons. Read the guardrails before drawing conclusions.

## Guardrails

- Wazuh rows have no byte field and are excluded. Volumes are seeded synthetic log attributes, not measured traffic.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
