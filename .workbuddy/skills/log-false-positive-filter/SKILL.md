---
name: log-false-positive-filter
description: Apply evidence-weighted false-positive rulings inside the ordered log flow using the fp-correlation-analyst engine, with threshold, precision/recall validation and top rationales. This skill should be used when asked to filter false positives in a pipeline, suppress benign alerts, or attach triage evidence to correlation clusters.
---

# False-positive filter

## Position in the flow

Stage **5 of 10** in the ordered log-analysis flow. Upstream: `log-correlation-engine`.
Downstream: `log-anomaly-baseline`.

- Datadog analogue: Monitor muting / Downtime
- Splunk analogue: ES notable event suppression

```mermaid
flowchart LR
  log-correlation-engine --> log-false-positive-filter --> log-anomaly-baseline
```

## Purpose

Invoke the existing `fp-correlation-analyst` correlation engine as flow stage 5 so rulings stay consistent with the standalone skill. Mirrors Datadog monitor muting/downtime and Splunk ES notable-event suppression.

## When to use

After correlation clusters are built and before anomaly, MITRE or timeline analysis.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-false-positive-filter/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`threshold`, `ruled_out`, `kept`, `evaluation_only`, `top_rulings` (uid, scenario, score, confidence, correlated_uids, rationale).

## Interpretation

Report ruled-out/kept counts and label precision/recall as validation-only. Use `top_rulings` to explain why specific alerts were deprioritized.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-false-positive-filter.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Never cite ground-truth labels as evidence; rulings are prioritization decisions, not proof of innocence. Use `--threshold` deliberately (4.0 conservative).
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
