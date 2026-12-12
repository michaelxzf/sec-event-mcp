---
name: log-threat-intel-references
description: Manage the verified internet reference catalog and attach authoritative public sources to every risk item, technique, scenario and binary profile in the HTML reports. Use when asked about internet reference data, threat-intel citations, ATT&CK/NIST/CISA/OWASP sources or reference coverage.
---

# Internet Threat-Intel Reference Catalog

## Purpose

`config/threat_references.json` is a versioned snapshot of authoritative public
sources verified with WebSearch/WebFetch on 2026-12-12: MITRE ATT&CK technique
pages, NIST SP 800-30 Rev. 1 and SP 800-83 Rev. 1, CISA malware analysis and
quarantine guidance, MITRE ATLAS and the OWASP 2025 Top 10 for LLM applications.
`sec_event_mcp/threat_refs.py` resolves catalog IDs to citations; every analysis
view attaches those citations to its risk items and to each emulated binary
profile, and renders clickable reference cards plus readable citation tables.

## When to use

When adding a new risk-scoring rule, scenario, technique or artifact class, and
when auditing which internet references back the report conclusions.

## Run

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-threat-intel-references/scripts/render_references.py
python3 scripts/regenerate_all.py     # every skill + every HTML
```

Outputs: `results/log-threat-intel-references.html` and
`results/log_threat_intel_references.json`.

## Catalog structure

`sources` (23 entries with `id`, `source`, `title`, `url`, `category`, `tactic`,
`technique`, `summary`, `verified_by`), `technique_map` (13 techniques),
`scenario_map` (20 scenarios), `artifact_map` (5 inferred binary classes),
`risk_map` (9 risk categories), `stage_map` and `expert_map`. Each entry in
`technique_map` points to an official ATT&CK page, so all 13 techniques observed
in the logs have internet reference data.

## Interpretation

Reference data is authoritative context for interpretation only. It never
changes the deterministic scores computed from local logs, and no external
content is fetched at report render time.

## Guardrails

- Reports stay self-contained and offline; links open external sources only when the user clicks them.
- No samples, binaries or credentials are fetched or stored by the catalog.
- Use `uid` as the unique event ID; `cursor_id` is the per-connector MCP poll cursor, not an ID.
- A new catalog entry needs a verified URL, source, short summary and retrieval date before it is mapped.
