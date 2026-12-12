---
name: log-quality-audit
description: Audit log quality for the sec-event-mcp dataset: field completeness, duplicate uids, timestamp ordering, ingestion gaps, cardinality and a quality score. This skill should be used when asked about log data quality, missing fields, timestamp skew, duplicates, cardinality, or before trusting downstream analytics.
---

# Log quality audit

## Position in the flow

Stage **3 of 10** in the ordered log-analysis flow. Upstream: `log-schema-normalization`.
Downstream: `log-correlation-engine`.

- Datadog analogue: Log indexes and quality metrics
- Splunk analogue: _indextime lag / | dbinspect

```mermaid
flowchart LR
  log-schema-normalization --> log-quality-audit --> log-correlation-engine
```

## Purpose

Detect ingestion defects before interpreting analysis results. Mirrors Datadog log index/quality metrics and Splunk `_indextime` lag / `| dbinspect` checks.

## When to use

After normalization, or whenever counts look wrong, timestamps look skewed, or a field seems empty.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-quality-audit/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`total`, `duplicate_uids`, `out_of_order_pairs`, `first_ts`, `last_ts`, `max_gap_seconds`, `median_gap_seconds`, `completeness`, `cardinality`, `quality_score`.

## Interpretation

A `quality_score` near 1.0 with `duplicate_uids: 0` and `out_of_order_pairs: 0` means the dataset is analysis-ready. Large `max_gap_seconds` or low completeness for core fields means correlation and anomaly results need qualification.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-quality-audit.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- `benign_reason` is excluded from the quality score because it is context, not a required log field.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
