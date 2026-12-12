---
name: log-ingest-inventory
description: Inventory log ingestion sources for the sec-event-mcp dataset, mapping Elastic, Splunk and Wazuh connectors to counts, formats, Splunk indexes and CLS/UI-telemetry sources. This skill should be used when asked where logs come from, what sources or indexes exist, how many events each connector holds, or to start the ordered log-analysis flow.
---

# Ingestion inventory

## Position in the flow

Stage **1 of 10** in the ordered log-analysis flow. Upstream: `raw data`.
Downstream: `log-schema-normalization`.

- Datadog analogue: Log sources, facets and indexes
- Splunk analogue: | metadata type=sourcetypes / indexes

```mermaid
flowchart LR
  raw data --> log-ingest-inventory --> log-schema-normalization
```

## Purpose

Establish the source map before any analysis: connectors, native formats, Splunk indexes, CLS topic and local interaction telemetry, plus event counts and the source actually used for this run. Mirrors Datadog log sources/facets and Splunk `| metadata type=sourcetypes`.

## When to use

To start a log investigation, audit ingestion coverage, or reconcile counts between the panel API, local JSONL queues and CLS.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-ingest-inventory/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`total`, `by_connector`, `by_format`, `by_splunk_index`, `sources`, `source_used`, `per_connector`.

## Interpretation

Compare `by_connector` with the configured generation plan (34/33/33). A mismatch means an ingestion or reset issue; `source_used` tells whether this run read the live API, local files or a saved JSON file.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-ingest-inventory.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Do not assume CLS totals equal local totals; CLS is cumulative with a 7-day retention window.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
