---
name: log-anomaly-baseline
description: Compute statistical anomaly baselines over log volume and signature frequency using 10-minute buckets and z-scores. This skill should be used when asked to detect volume spikes, unusual signature frequency, outliers, or to establish a baseline for Datadog-style anomaly monitors / Splunk ITSI.
---

# Anomaly baseline

## Position in the flow

Stage **6 of 10** in the ordered log-analysis flow. Upstream: `log-false-positive-filter`.
Downstream: `log-mitre-mapping`.

- Datadog analogue: Anomaly monitors
- Splunk analogue: ITSI / | anomalydetection

```mermaid
flowchart LR
  log-false-positive-filter --> log-anomaly-baseline --> log-mitre-mapping
```

## Purpose

Measure whether any time bucket or signature deviates from the dataset baseline. Mirrors Datadog anomaly monitors and Splunk ITSI / `| anomalydetection`.

## When to use

After false-positive filtering, to separate normal alert volume from unusual bursts.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-anomaly-baseline/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`bucket_minutes`, `buckets`, `mean_per_bucket`, `pstdev`, `time_outliers`, `signature_outliers`, `timeline`.

## Interpretation

Outliers are |z| >= 2. Report both time and signature outliers; a uniformly generated dataset can legitimately show zero time outliers but a few signature outliers.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-anomaly-baseline.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- With only a handful of buckets, z-scores are descriptive, not significance tests; do not call them incidents without corroboration.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
