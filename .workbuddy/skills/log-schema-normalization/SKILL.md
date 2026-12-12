---
name: log-schema-normalization
description: Normalize native ECS 8.11, Splunk CIM/HEC and Wazuh alerts.json documents into canonical attributes with Datadog standard attributes and Splunk CIM data-model mapping. This skill should be used when asked to unify log schemas, map fields, compute field coverage, or reconcile platform-native formats before analysis.
---

# Schema normalization

## Position in the flow

Stage **2 of 10** in the ordered log-analysis flow. Upstream: `log-ingest-inventory`.
Downstream: `log-quality-audit`.

- Datadog analogue: Standard attributes (service, env, host, source, status)
- Splunk analogue: CIM data models / props.conf

```mermaid
flowchart LR
  log-ingest-inventory --> log-schema-normalization --> log-quality-audit
```

## Purpose

Produce one canonical record shape (11 fields plus `dd.*` standard attributes and `splunk.*` metadata) so downstream stages are format-independent. Mirrors Datadog standard attributes and Splunk CIM data models / `props.conf`.

## When to use

To add a new source format, explain a field mapping, or verify that every connector exposes the canonical fields.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-schema-normalization/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`canonical_fields`, `coverage`, `datadog_standard_attributes`, `splunk_cim_models`, `native_field_counts`, `mapping`.

## Interpretation

Read `coverage` for missing canonical fields; `splunk_cim_models` shows how actions were classified into Authentication, Network, Endpoint, Web or Change; `native_field_counts` documents how many distinct native keys were folded.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-schema-normalization.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Keep native documents intact for audit; normalization is a projection, not a replacement. `benign_reason` is legitimately sparse.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
