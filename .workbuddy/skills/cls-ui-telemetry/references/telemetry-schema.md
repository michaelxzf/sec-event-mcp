# UI interaction telemetry schema and query cookbook

## Local JSONL record (`data/ui_interactions.jsonl`)

One JSON object per line, append-only, ids assigned monotonically by the backend.
`sec_event_mcp/ui_telemetry.py` owns the store and measurements.

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | int | Monotonic record id, also the auto-stream cursor |
| `ts` | ISO 8601 | Server receive time (UTC) |
| `client_ts` | ISO 8601 | Browser timestamp |
| `session_id` | string | Anonymous per-tab session id (`s-xxxxxxxx`) |
| `view` | string | Active panel view when the interaction happened |
| `action` | enum | `load`, `view`, `click`, `submit`, `api`, `error` |
| `target` | string | Element id / button label / `METHOD /api/path` (query string stripped) |
| `status` | enum | `ok` or `error` |
| `duration_ms` | int | Elapsed time for `api` actions, 0 otherwise |
| `detail` | string | Short error message, no values or credentials |

Config lives under `ui_telemetry` in `config/settings.json`: `enabled`, `file`,
`batch_size` (records per CLS upload batch), `flush_ms` (browser flush interval),
`capture_api`.

## CLS fields

`cls_client.flatten_ui()` maps a local record into these string contents on the
same topic as generated events. New fields were added to the topic's key-value
index through `ModifyIndex`; fields with SQL enabled are marked.

| Field | SQL | Notes |
| --- | --- | --- |
| `event_type` | yes | Always `ui_interaction`; the discriminator |
| `connector` | yes | Always `web-ui` |
| `action` | yes | Same enum as local |
| `view` | yes | Same as local |
| `target` | yes | Same as local |
| `status` | yes | Same as local |
| `duration_ms` | yes | Indexed as `long`, usable with `avg`/`max` |
| `uid` | no | `ui-000001` style |
| `id` | no | Local record id as text |
| `session_id` | no | Anonymous session |
| `generated_at` | no | Same as `ts` |
| `client_ts` | no | Browser timestamp |
| `message` | no | `action + target` |
| `detail` | no | Short error message |
| `event_json` | no | Full record as compact JSON |

Generated security events in the same topic lack `event_type` and carry `verdict`,
`scenario`, `ground_truth`, `technique`, `src_ip`, `event_json`, etc. Always scope
interaction queries with `event_type:ui_interaction`. Conversely, aggregations over
`*` now include interaction rows, so a `GROUP BY verdict` can return a `null`
bucket; scope generated-event analytics with `NOT event_type:ui_interaction` or
`connector:(elastic OR splunk OR wazuh)` before interpreting verdict counts.

## Interfaces

| Interface | Purpose |
| --- | --- |
| `ui_interaction_stats(minutes)` | Local aggregates: totals, sessions, by_action, by_view, by_status, api_calls, avg/p95/max duration, top_api_targets, error_rate, timeline |
| `ui_interaction_events(limit, action, view, status, session_id)` | Recent local records |
| `cls_ui_interactions(query, minutes, limit, sort)` | CLS search scoped to interaction rows |
| `ui_interaction_report(minutes)` | Local stats + CLS `GROUP BY action` aggregation |
| `cls_stream_status()` | Includes `ui` block: local, cursor, uploaded, pending, last_upload |
| `GET /api/ui/stats`, `GET /api/ui/events` | Same local data over authenticated HTTP |
| `POST /api/ui/query`, `POST /api/ui/mcp/query` | CLS query direct or via first-party MCP |
| `POST /api/cls/upload` | Force a stream cycle (uploads pending interactions too) |

## CQL / CQL|SQL cookbook

CLS `SearchLog` uses `QuerySyntax=1` (CQL). The SQL part follows a `|` pipe. Time
windows are milliseconds relative to now and are controlled by `minutes`.

```
event_type:ui_interaction
event_type:ui_interaction AND view:cls
event_type:ui_interaction AND action:api AND status:error
event_type:ui_interaction AND session_id:s-abc12345
event_type:ui_interaction | SELECT action, count(*) as cnt GROUP BY action
event_type:ui_interaction | SELECT view, count(*) as cnt GROUP BY view
event_type:ui_interaction | SELECT status, count(*) as cnt GROUP BY status
event_type:ui_interaction | SELECT target, count(*) as cnt GROUP BY target
event_type:ui_interaction AND action:api | SELECT target, count(*) as cnt, avg(duration_ms) as avg_ms, max(duration_ms) as max_ms GROUP BY target
```

When a query contains `event_type` already, `ui_query()` leaves it untouched;
otherwise it wraps the expression as `event_type:ui_interaction AND (<query>)`.

## Interpreting counts

- `local` >= `uploaded` while the daemon (10s interval) has pending records.
- CLS count can be lower than `uploaded` outside the requested `minutes` window or
  after the 7-day retention period; widen `minutes` up to 10080 before concluding
  data is missing.
- `ui_cursor` equals the id of the last uploaded local record; `_stream_ui()`
  resumes from there after a restart.
- `api` action rows are generated for every `api()` call in `web/app.js`, so their
  count also reflects panel refreshes, not only user clicks.
