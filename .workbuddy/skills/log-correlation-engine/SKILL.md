---
name: log-correlation-engine
description: Build signature and entity correlation clusters across Elastic, Splunk and Wazuh alerts by shared (action, technique) signatures and source IPs. This skill should be used when asked to correlate logs, group alerts, find benign twins of a signature, or identify cross-source clusters before false-positive filtering.
---

# Correlation engine

## Position in the flow

Stage **4 of 10** in the ordered log-analysis flow. Upstream: `log-quality-audit`.
Downstream: `log-false-positive-filter`.

- Datadog analogue: Trace/log correlation by attributes
- Splunk analogue: transaction / stats by fields

```mermaid
flowchart LR
  log-quality-audit --> log-correlation-engine --> log-false-positive-filter
```

## Purpose

Group alerts into signature clusters and entity clusters, exposing group size, connectors, benign-context ratio and scenario mix. Mirrors Datadog attribute-based log/trace correlation and Splunk `transaction` / `stats by`.

## When to use

To explain why alerts look alike, to find cross-connector corroboration, or to supply clusters to a ruling engine.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-correlation-engine/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`signature_groups`, `entity_groups`, `cross_source_groups`, `top_signatures`, `top_entities`.

## Interpretation

A signature with both benign and genuine scenarios is a benign-twin group; `benign_context_ratio` estimates how much analyst context the group carries. `cross_source_groups` counts signatures observed in more than one connector.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-correlation-engine.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Shared signatures do not prove common cause; require entity or context peers before propagating an explanation.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
