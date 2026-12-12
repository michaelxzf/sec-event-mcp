---
name: log-incident-timeline
description: Build an ordered incident timeline of log events in 10-minute phases with ruled-out counts, tactic mix and notable high-risk events. This skill should be used when asked to reconstruct an incident chronology, sequence of alerts, phase breakdown, or a timeline for a report.
---

# Incident timeline

## Position in the flow

Stage **8 of 10** in the ordered log-analysis flow. Upstream: `log-mitre-mapping`.
Downstream: `log-metrics-dashboard`.

- Datadog analogue: Event stream
- Splunk analogue: timechart / transaction

```mermaid
flowchart LR
  log-mitre-mapping --> log-incident-timeline --> log-metrics-dashboard
```

## Purpose

Turn the alert set into an ordered flow of phases and events. Mirrors the Datadog event stream and Splunk `timechart` / `transaction`.

## When to use

After MITRE mapping, to narrate what happened in order.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-incident-timeline/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`phases`, `timeline` (phase, bucket, count, ruled_out, tactics, events), `notable`.

## Interpretation

Walk phases in order, noting where false positives were ruled out and where high-risk techniques appear. Do not infer causality purely from adjacency.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-incident-timeline.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Timestamps are generated, not real incident times; present the timeline as a dataset chronology.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
