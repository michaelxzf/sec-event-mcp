---
name: log-metrics-dashboard
description: Produce KPI sets, Datadog dashboard widget specs and equivalent Splunk SPL queries from all upstream log-flow stage outputs. This skill should be used when asked for log metrics, dashboards, KPI summaries, SPL queries, or Datadog-style widget definitions.
---

# Metrics dashboard

## Position in the flow

Stage **9 of 10** in the ordered log-analysis flow. Upstream: `log-incident-timeline`.
Downstream: `log-flow-diagram`.

- Datadog analogue: Dashboard widgets / monitors
- Splunk analogue: stats / timechart / datamodel

```mermaid
flowchart LR
  log-incident-timeline --> log-metrics-dashboard --> log-flow-diagram
```

## Purpose

Aggregate the flow into a compact dashboard contract. Mirrors Datadog dashboard widgets/monitors and Splunk `stats` / `timechart` / `datamodel`.

## When to use

As the last analytical stage before visualization, or to answer metric questions directly.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-metrics-dashboard/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`kpis`, `datadog_widgets`, `splunk_queries`.

## Interpretation

Report `fp_ratio`, `quality_score`, `ruled_out`, `signature_groups` and `tactics` together; widget and SPL specs are ready-to-adapt vendor translations.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-metrics-dashboard.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Queries are templates for the normalized schema, not executable against a real vendor index without adapting index and field names.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
