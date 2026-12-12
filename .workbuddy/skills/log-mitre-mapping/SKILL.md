---
name: log-mitre-mapping
description: Map MITRE ATT&CK techniques from the log dataset to tactics, severity and a heatmap, with high-risk technique identification. This skill should be used when asked about MITRE coverage, tactics, technique heatmaps, risk scoring, or security-signal severity in logs.
---

# MITRE ATT&CK mapping

## Position in the flow

Stage **7 of 10** in the ordered log-analysis flow. Upstream: `log-anomaly-baseline`.
Downstream: `log-incident-timeline`.

- Datadog analogue: Security signals
- Splunk analogue: ES MITRE lookups / risk scores

```mermaid
flowchart LR
  log-anomaly-baseline --> log-mitre-mapping --> log-incident-timeline
```

## Purpose

Translate raw technique ids into tactic buckets and severity labels. Mirrors Datadog security signals and Splunk ES MITRE lookups / risk scores.

## When to use

After anomaly analysis, to describe what the alerts represent in ATT&CK terms.

## Run

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 .workbuddy/skills/log-mitre-mapping/scripts/run_stage.py
```

The whole ordered flow (all 10 stages into one JSON) is
`SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json`.
Stage inputs/outputs are defined in `sec_event_mcp/logflow.py` (`STAGES`).

## Output fields

`techniques`, `by_technique`, `by_tactic`, `high_risk_techniques`, `high_risk_events`, `severity`, `tactic_table`.

## Interpretation

Lead with tactic distribution and `high_risk_events`; `Unmapped` techniques indicate a gap in the tactic table that should be documented rather than hidden.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/log-mitre-mapping.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Severity here is a static mapping for triage priority, not a detection confidence.
- Ordering matters: run upstream stages first (or use `run_all`), because this stage consumes their outputs.
- Never hardcode credentials; the password comes from `SEC_EVENT_WEB_PASSWORD` or VM-only `config/web.auth.env`.
- Flow position and skill name can be cross-checked in `.workbuddy/skills/flow-manifest.json`.
