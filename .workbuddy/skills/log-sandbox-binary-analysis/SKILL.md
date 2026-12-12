---
name: log-sandbox-binary-analysis
description: Emulate a sandbox run for potential malicious binaries using log evidence only: inferred artifact type, projected process/network/filesystem behaviors and verdicts. Use when asked for sandbox or binary analysis from logs.
---

# Sandbox Binary Analysis

## Purpose

Candidate rows mentioning binaries, shells or payloads are profiled statically from message text, then an emulated detonation timeline projects behaviors from scenario, action and technique fields.

## When to use

When the ten-stage flow has been regenerated and this analysis view or its HTML
report is needed. Category: analysis view (not one of the ten ordered stages).

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-sandbox-binary-analysis/scripts/render_sandbox.py
```

The script writes `results/log-sandbox-binary-analysis.html` (animated, diagram-driven HTML report) and
`results/log_sandbox_binary_analysis.json` (machine-readable payload). To regenerate every skill report
at once, run `python3 scripts/regenerate_all.py`.

## HTML report contents

KPI cards, an explicit analysis-flow diagram, multiple data-driven charts
(bars, matrices, graphs, timelines, heatmaps, ribbons, cards), a click-to-inspect
JSON panel and an effects toggle. The report is self-contained and offline.
A "Per-process purpose analysis" table explains the purpose of every projected
process, and a "Real detonation checklist" states what an isolated real sandbox
would have to confirm before any projected verdict becomes observed telemetry.
If attested telemetry is supplied under `results/real_sandbox/`, an "Observed
process telemetry" table reports the real processes instead; see
`sec_event_mcp/real_sandbox.py` and the README for the schema.

## Interpretation

Candidate rows mentioning binaries, shells or payloads are profiled statically from message text, then an emulated detonation timeline projects behaviors from scenario, action and technique fields. Read the guardrails before drawing conclusions.

## Guardrails

- SAFETY: evidence-based emulation. No binary or sample is fetched, written or executed; no command is run. Projected behavior is not observed telemetry.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- Never print credentials; all data comes from local logs and regenerated results.
- Cross-check the skill name in `.workbuddy/skills/flow-manifest.json` and `results/html_index.json`.
