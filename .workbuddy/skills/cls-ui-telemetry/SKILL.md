---
name: cls-ui-telemetry
description: Query and interpret control-panel UI interaction telemetry for the sec-event-mcp project, stored as a local JSONL file on the VM and auto-streamed into Tencent Cloud CLS. This skill should be used when asked about UI interactions, clicks, view switches, API latency, error rates, session activity, activity measurements, or when querying the CLS topic for event_type:ui_interaction records and their CQL|SQL aggregations.
---

# CLS UI Interaction Telemetry

## Purpose

Measure and explain how the sec-event-mcp web control panel is used. Every view
switch, click, form submit and API call is recorded as metadata only, written to
`data/ui_interactions.jsonl` on the VM, then auto-streamed into the same Tencent
Cloud CLS topic as the synthetic security events with `event_type:ui_interaction`.
Two stores are always available: the local JSONL (immediate, complete) and CLS
(queryable, aggregated, 7-day retention). Cross-check both when answering.

## When to use

To answer questions such as: how many interactions happened today, which views or
buttons are used most, which API calls are slow or failing, how many sessions were
active, whether auto-stream is keeping up, or what a given CQL|SQL aggregation over
`event_type:ui_interaction` returns.

## Environment

- Public panel: `http://43.173.160.204:8088` (Basic auth or `/login?token=` session
  cookie). Credentials live in VM-only `config/web.auth.env`; never hardcode them.
- VM deploy directory: `/opt/sec-event-mcp`.
- Local interaction store: `/opt/sec-event-mcp/data/ui_interactions.jsonl`.
- Stream state: `/opt/sec-event-mcp/data/cls_stream_state.json` with `ui_cursor`,
  `ui_uploaded`, `last_ui_upload`.
- CLS: `ap-guangzhou`, topic `7d35edbd-ad89-45d1-86f7-405e2ebdac2b`
  (`sec-event-mcp-events`), 7-day retention; keys from VM-only `config/cls.env`.
- First-party MCP server `sec-events-cls-query` on `127.0.0.1:9101/mcp` (VM
  loopback); official `cls-mcp-server` on `127.0.0.1:9100/mcp`.

## Query workflow

1. To establish the local baseline, call `ui_interaction_stats` (optionally with a
   `minutes` window) and `ui_interaction_events` for recent raw records. From off-VM,
   use `GET /api/ui/stats` and `GET /api/ui/events` on the public panel instead.
2. To query CLS, call `cls_ui_interactions` with a CQL or CQL|SQL expression, or
   `POST /api/ui/query` on the panel. Both scope the query to
   `event_type:ui_interaction` automatically; an explicit `event_type` in the
   expression is respected. Use a `minutes` window that covers the period (10080 for
   7 days) rather than the small default when looking at historical data.
3. To compare both stores, call `ui_interaction_report`, which returns local
   measurements alongside the CLS `GROUP BY action` aggregation.
4. To check streaming health, call `cls_stream_status` and inspect its `ui` block:
   `local`, `cursor`, `uploaded`, `pending`, `last_upload`. A nonzero `pending`
   means new interactions have not reached CLS yet (the daemon runs every 10s);
   `POST /api/cls/upload` or the `cls_stream_once` tool forces a flush.
5. To report findings, state total interactions, sessions, action/view breakdown,
   API call count with average/p95 latency, error rate, and the CLS row count;
   explain any gap between the local and CLS counts as upload lag or retention.

## CQL recipes

Start from `references/telemetry-schema.md` for the field list and a fuller cookbook.
Common expressions:

- `event_type:ui_interaction` — all interaction records.
- `event_type:ui_interaction AND action:api AND status:error` — failed API calls.
- `event_type:ui_interaction | SELECT action, count(*) as cnt GROUP BY action`.
- `event_type:ui_interaction | SELECT view, count(*) as cnt GROUP BY view`.
- `event_type:ui_interaction AND action:api | SELECT target, count(*) as cnt, avg(duration_ms) as avg_ms GROUP BY target`.

## HTML report

`python3 scripts/regenerate_all.py` regenerates this skill and its self-contained,
animated HTML report `results/cls-ui-telemetry.html`: KPI cards, an explicit analysis-flow
diagram, data-driven charts and a click-to-inspect JSON panel. All reports are listed
in `results/gallery.html`; coverage is asserted from `results/html_index.json`.

## Guardrails

- Never include credentials, AK/SK, form values or query strings in a report; the
  telemetry intentionally records only identifiers and timings.
- Do not confuse UI interactions with the synthetic security events in the same
  topic: filter on `event_type:ui_interaction`; generated event rows have
  `connector` set to `elastic`, `splunk` or `wazuh`, while interaction rows have
  `connector:web-ui`.
- `duration_ms` is a numeric (`long`) index field; use it with `avg`/`max` in the SQL
  part of a query, not in the CQL filter as free text.
