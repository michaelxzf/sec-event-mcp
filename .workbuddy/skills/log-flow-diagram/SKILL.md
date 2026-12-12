---
name: log-flow-diagram
description: Generate a standalone interactive flow diagram of the ordered ten-stage log-analysis pipeline with real stage metrics, vendor mappings and clickable stage detail. This skill should be used when asked for a flow diagram, pipeline visualization, ordered stage chart, or to show how log analysis stages connect.
---

# Flow visualization

## Position in the flow

Stage **10 of 10** in the ordered log-analysis flow. Upstream: `log-metrics-dashboard`.
Downstream: `report / answer`.

- Datadog analogue: Service map / pipeline view
- Splunk analogue: Data flow / lineage diagrams

```mermaid
flowchart LR
  log-metrics-dashboard --> log-flow-diagram --> report / answer
```

## Purpose

Visualize the pipeline as a directed left-to-right flow (instead of a 3D scene), with ten ordered stages, arrows, per-stage highlights, Datadog/Splunk analogues and expandable stage output. Mirrors Datadog service maps / pipeline views and Splunk data-flow diagrams.

## When to use

At the end of the flow, or whenever the ordered analysis chain needs to be shown.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-flow-diagram/scripts/draw_flow.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`stages` (order, skill, stage, title, vendor, highlight, input, output), `mode`, `layout`; plus the generated HTML file.

## Interpretation

Present stages in order with their highlight metrics; click a stage to inspect its full output and vendor analogue.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-flow-diagram.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- The diagram is a flow of stages, not a 3D evidence scene; for a single-alert rationale use `fp-3d-analysis-diagram`. Regenerate after any new flow run.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
