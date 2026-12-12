# sec-event-mcp

Three independent **MCP connectors that generate synthetic security events** in
three commonly used SIEM formats, plus MCP-client tooling to test them, generate a
labelled 100-event dataset, and poll that dataset back through three different MCP
transports.

| Connector | Format | streamable-http | SSE | stdio |
| --- | --- | --- | --- | --- |
| `elastic` | Elastic Security / ECS 8.11 alert document | 8801 | 8901 | yes |
| `splunk` | Splunk ES CIM fields in an HTTP Event Collector envelope | 8802 | 8902 | yes |
| `wazuh` | Wazuh `alerts.json` alert document | 8803 | 8903 | yes |

`elastic`, `splunk` and `wazuh` were chosen as the three most commonly used open
SIEM/log stacks. Each connector is a separate MCP server with its own name, schema,
tool surface, port and JSONL queue under `data/<connector>/events.jsonl`.

## Event labels

* `true_positive` ("genuine"): real malicious activity, e.g. reverse shell,
  brute-force success, exfiltration, web shell. 10 scenarios, MITRE ATT&CK tagged.
* `false_positive`: benign activity that looks like an alert, e.g. approved
  vulnerability scanner, helpdesk password reset, scheduled backup, authorised
  pentest. 10 scenarios, each with a `benign_reason`.

Every record is an envelope with `id`, `connector`, `uid`, `verdict`,
`ground_truth`, `scenario`, `generated_at` and the platform-native `event` document,
so a detection pipeline can be scored against the ground truth.

## Configuration

`config/settings.json` is the single source of truth; `config/settings.default.json`
is the shipped snapshot used by "Restore defaults". It covers project identity,
binding host, data/results/pid directories, seed, web host/port, MCP transports,
tools and resources, per-connector name/title/format/index/transport/ports/enabled,
the exact generation plan and the polling transports/page sizes. `sec_event_mcp/config.py`
validates and saves it; `core.py`, `client.py`, the launch scripts and the test
scripts all read from it. Port, transport and `enabled` changes need a server restart.

## Install and run

```bash
pip install -r requirements.txt
./scripts/start_servers.sh      # connectors, loopback only; logs and pids in .pids/
./scripts/start_web.sh          # control panel on http://127.0.0.1:8088
./scripts/stop_servers.sh
```

## Web control panel

`sec_event_mcp/web.py` (FastAPI) serves `web/` and a JSON API. Every screen is driven
by the config and live MCP health:

| View | What it shows / does |
| --- | --- |
| Dashboard | live connector status, KPIs, dataset split, config summary, launch plan, quick test buttons |
| Settings | **every configured key**, editable by group or as raw JSON; save / restore defaults |
| Connectors | per-connector config, all three endpoint URLs, tool list, native schema fields, scenario catalog |
| Generate | `generate_batch`, `generate_event`, `reset` with count / FP count / seed / transport controls |
| Poll | `poll_events` over stdio, SSE or streamable-http, cursor/filter/drain controls, native-document viewer |
| Poll Flow | live MCP protocol demo: phase diagram, 24-step timeline with request/response detail, cursor chains and reconciliation |
| Events | dataset browser with verdict/connector filters and full event detail |
| Tests & Reports | run the three scripts and inspect their JSON reports |
| Servers & Logs | start / stop / restart the config-driven launch plan and tail process logs |
| CLS | streaming status, CQL/SQL queries, official and first-party CLS MCP connectors |
| Activity | UI interaction measurements, breakdowns by action/view and CLS queries |
| Export | direct GET downloads in JSONL / JSON / CSV / ZIP with an automation contract |

API: `GET/PUT /api/config`, `POST /api/config/reset`, `GET /api/status`,
`POST /api/generate`, `POST /api/event`, `POST /api/reset`, `POST /api/poll`,
`POST /api/poll/demo`, `GET /api/events`, `GET /api/reports`,
`POST /api/test/{smoke,generate100,final,polldemo}`,
`POST /api/servers/{start,stop,restart}`, `GET /api/logs`,
`GET /api/export/{manifest,events,ui-interactions,cls,bundle}`.

The Events view's **Limit (rows)** (1–200, enforced by `GET /api/events`) is applied
immediately when the value changes, and the table header shows `N rows · limit M`.
In the Poll view, **Page size** is the MCP `poll_events` limit; "Drain all pages"
repeats it until the queue is exhausted, so drain can legitimately return more rows
than the page size.

**Event identity:** `uid` (for example `ela-20261211-0004-91e8a87a2263`) is the
globally unique event ID used by the UI tables, exports, CLS logs and the log-flow
engine. The numeric `id` assigned by `EventStore.append()` is a *per-connector*
cursor for `poll_events` / `since_id` — each queue starts at 1, so `(connector, id)`
is unique but `id` alone is not. Every external surface exposes it as `cursor_id`
(`/api/events`, `/api/poll`, CLS fields, event detail JSON) so it is never mistaken
for an event ID.

## Public / remote access

`web.host` is `0.0.0.0` in the shipped config, so the panel is served on the VM's
public IP (`web.public_url`, default `http://43.173.160.204:8088`). Because the API
can start/stop servers, edit config and run tests, `web.auth.enabled` is `true` and
**all** routes (UI, static files and API) require HTTP Basic auth. The middleware
fails closed with 503 if `SEC_EVENT_WEB_PASSWORD` is unset.

Credentials live outside the repository in `config/web.auth.env` (gitignored):

```bash
printf 'SEC_EVENT_WEB_USER=mike\nSEC_EVENT_WEB_PASSWORD=<strong-password>\n' > config/web.auth.env
chmod 600 config/web.auth.env
./scripts/start_web.sh
```

`start_web.sh` sources that file and validates the config before launching uvicorn.
Open `http://<public-ip>:8088` and enter the Basic credentials, or use the one-click
link `http://<public-ip>:8088/login?token=<password>` which sets an HttpOnly session
cookie and redirects to the panel (no auth dialog, works with relative API fetches).
The MCP connectors themselves remain bound to `127.0.0.1`; only the control plane is
public. If loopback-only access is preferred, set `web.host` to `127.0.0.1` and use:

```bash
ssh -L 8088:127.0.0.1:8088 user@host   # then open http://127.0.0.1:8088
```

To register the connectors in an MCP client, use `mcp.example.json` (merge its
`mcpServers` entries). Servers bind to `127.0.0.1` intentionally; use an SSH
tunnel if remote access is required: `ssh -L 8801:127.0.0.1:8801 user@host`.

## MCP tools and resources

| Tool | Purpose |
| --- | --- |
| `health()` | connector identity, schema, version, queue depth |
| `describe_schema()` | native field list, scenarios, sample document |
| `generate_event(verdict?, seed?)` | generate and queue one labelled event |
| `generate_batch(count, false_positive_count, seed?)` | exact verdict split |
| `poll_events(since_id?, limit?, verdict?)` | cursor-based queue polling |
| `stats()` | counts by verdict and scenario |
| `reset()` | clear the connector queue |

Resource: `events://<connector>/recent` returns the last 10 events as JSON.

## Workflow

```bash
python3 scripts/smoke_test.py       # 1. test all three connectors over streamable-http
python3 scripts/generate_100.py     # 2. exactly 100 events: 33 FP (1/3), 67 genuine (2/3)
python3 scripts/final_poll_test.py  # 3. poll via stdio / SSE / streamable-http
```

`generate_100.py` splits the workload 34/33/33 across the connectors with 11 false
positives each, giving exactly 33 false positive and 67 genuine events (the exact
integer approximation of 1/3 and 2/3 of 100). Generation is seeded and deterministic;
`reset()` makes the dataset reproducible. Reports are written to `results/`.

`final_poll_test.py` is the "poll them differently" step: `elastic` is spawned as a
**stdio** subprocess and polled in 7-event pages, `splunk` is reached over legacy
**HTTP+SSE** in 5-event pages and cross-checked with an MCP **resource** read,
`wazuh` is reached over **streamable-http** in one page and cross-checked with
`stats()`. It then reconciles all 100 events, verifies unique ids/uids, native
schema fields and the 33/67 split.

## MCP poll flow demo

```bash
python3 scripts/poll_demo.py   # or: Poll Flow → "Run live MCP poll demo" in the UI
```

`sec_event_mcp/poll_demo.py` records the real MCP conversation (24 steps by default)
while polling the 100-event dataset:

```
MCP client -> initialize -> tools/list -> poll_events(cursor loop)
           -> resources/read -> stats -> reconcile
```

* `elastic` over **stdio**: 5 `poll_events` pages with `limit=7` (34 events)
* `splunk` over **SSE**: 7 pages with `limit=5` (33 events), plus a
  `resources/read` of `events://splunk/recent`
* `wazuh` over **streamable-http**: 1 page with `limit=100` (33 events)
* `stats` cross-check per connector, then reconciliation into 100 unique events
  with 33 false positive + 67 genuine

Each step stores its request, compact response, note and duration. The demo is
read-only and writes `results/poll_demo_report.json`; the UI shows the phase
diagram, clickable timeline, step detail and per-connector cursor chains.

## Tencent Cloud CLS: auto-stream + MCP query

**Yes, CLS can be queried through MCP.** Tencent publishes the official
[`cls-mcp-server`](https://github.com/Tencent/cls-mcp-server) (Apache-2.0, npm
`cls-mcp-server`, docs: https://cloud.tencent.com/document/product/614/78982).
It is query-only: `SearchLog`, `DescribeLogContext`, `TextToSearchLogQuery`,
`DescribeIndex`, `DescribeLogHistogram`, `DescribeTopics`, metric/alarm tools and
timestamp helpers (20 tools in v1.4.0). It does **not** upload logs. Upload is
handled by `/structuredlog` via `tencentcloud-cls-sdk-python`; query by the Cloud
API 3.0 `SearchLog` SDK (`tencentcloud-sdk-python-cls`).

This project therefore runs both:

| Piece | Where | What it does |
| --- | --- | --- |
| `sec_event_mcp/cls_client.py` | VM | idempotent logset/topic/index setup, flattened structured upload, CQL / CQL\|SQL `SearchLog` |
| `sec_event_mcp/cls_stream.py` | VM | cursor-per-connector auto-stream daemon (configurable interval/batch), restartable state in `data/cls_stream_state.json` |
| `sec_event_mcp/cls_mcp.py` | VM, `127.0.0.1:9101/mcp` | first-party MCP connector: `cls_search_logs`, `cls_describe_topics`, `cls_describe_index`, `cls_stream_status`, `cls_stream_once`, `cls_ensure_resources` |
| official `cls-mcp-server` | VM, `127.0.0.1:9100/mcp` | 20 official query tools; started with `npx -y node@22` because the VM's Node 18 is below the package's >=20 requirement |
| **CLS** view in the web UI | public panel | stream status/controls, CQL query form, results, MCP tool list, "Query via MCP" |

Setup (credentials live only in `config/cls.env`, mode 600, gitignored; never in GitHub):

```bash
pip install -r requirements.txt
printf 'TENCENTCLOUD_SECRET_ID=<id>\nTENCENTCLOUD_SECRET_KEY=<key>\n' > config/cls.env
chmod 600 config/cls.env
./scripts/start_servers.sh          # also starts the first-party CLS MCP connector
./scripts/start_cls_mcp_server.sh   # official server, HTTP mode on cls.mcp.port
./scripts/start_cls_stream.sh       # auto-stream daemon
```

Example queries (millisecond time window, 24 h in these examples because the
generated dataset backdates timestamps):

```bash
python3 -m sec_event_mcp.cls_stream --status
curl -X POST -u 'mike:<password>' -H 'Content-Type: application/json' \
  -d '{"query":"* | SELECT verdict, count(*) as cnt GROUP BY verdict","minutes":1440}' \
  http://43.173.160.204:8088/api/cls/query
curl -X POST -u 'mike:<password>' -H 'Content-Type: application/json' \
  -d '{"query":"verdict:false_positive","minutes":1440,"limit":5}' \
  http://43.173.160.204:8088/api/cls/mcp/query
```

`mcp.example.json` lists both CLS MCP URLs. The dedicated CLS resources are
logset `sec-event-mcp-logset` and topic `sec-event-mcp-events` in
`ap-guangzhou`, with a full-text index plus key-value indexes on `verdict`,
`scenario`, `connector`, `action`, `technique`, `uid`, `src_ip`, `user`,
`message` and `event_json`.

API: `GET /api/cls/status`, `POST /api/cls/ensure`, `POST /api/cls/upload`,
`POST /api/cls/query`, `POST /api/cls/mcp/query`,
`POST /api/cls/stream/{start,stop,restart}`.

## UI interaction telemetry

The panel measures its own interactions (view switches, clicks, form submits and
API calls) without collecting form values, query strings or credentials. Each
record carries an id, server/browser timestamps, anonymous session id, view,
action, target, status and duration. `web/app.js` batches metadata to
`POST /api/ui/events`; `sec_event_mcp/ui_telemetry.py` writes
`data/ui_interactions.jsonl` on the VM with file locking, and
`sec_event_mcp/cls_stream.py` streams new ids into the same CLS topic as
`event_type:ui_interaction` via a second cursor (`ui_cursor`, `ui_uploaded`).

| Interface | Purpose |
| --- | --- |
| `GET /api/ui/stats`, `GET /api/ui/events` | local measurements and recent records |
| `POST /api/ui/query`, `POST /api/ui/mcp/query` | CLS CQL/CQL\|SQL queries, direct or through MCP |
| `ui_interaction_stats`, `ui_interaction_events`, `cls_ui_interactions`, `ui_interaction_report` | first-party MCP tools (`127.0.0.1:9101/mcp`) |
| **Activity** view in the web UI | KPIs, action/view breakdown, timeline, local records, CLS query form |

Configure it under `ui_telemetry` in `config/settings.json` (`enabled`, `file`,
`batch_size`, `flush_ms`, `capture_api`). `POST /api/cls/ensure` extends the topic
index with the interaction fields via `ModifyIndex` when they are missing.

Because both record types share a topic, `* | SELECT verdict ... GROUP BY verdict`
now also returns a `null` verdict bucket for interaction rows; scope
generated-event analytics with `NOT event_type:ui_interaction`.

For WorkBuddy, `.workbuddy/skills/cls-ui-telemetry/` is an expert skill that knows
this schema, the two stores, the MCP tools and the CQL recipes. Install it as a
user skill to make it available in every workspace:

```bash
cp -R .workbuddy/skills/cls-ui-telemetry ~/.workbuddy/skills/
```

Example CQL expressions:

```
event_type:ui_interaction AND action:api AND status:error
event_type:ui_interaction | SELECT action, count(*) as cnt GROUP BY action
event_type:ui_interaction AND action:api | SELECT target, avg(duration_ms) as avg_ms GROUP BY target
```

## Expert skills for WorkBuddy

Four project skills live under `.workbuddy/skills/` and are installed as user
skills (`cp -R .workbuddy/skills/* ~/.workbuddy/skills/`):

| Skill | Purpose |
| --- | --- |
| `cls-ui-telemetry` | query UI interaction measurements in the local JSONL and CLS |
| `fp-correlation-analyst` | evidence-weighted false-positive rulings from benign context, shared `(action, technique)` signature groups, entity proximity and MITRE risk |
| `fp-3d-analysis-diagram` | standalone interactive 3D diagram explaining why an alert is plausibly ruled out |
| `fp-triage-workflow` | chain correlation, diagrams and a Markdown triage report |

The correlation logic is a deterministic expert system (no model calls, no label
leakage: `verdict`, `ground_truth` and `labels.ground_truth` are excluded from
features). On the 100-event dataset the conservative threshold `4.0` rules out
33/33 false positives with precision 1.0; a 50%-context-masked ablation at
threshold `1.5` recovers 6 rulings purely from correlation at precision 0.95.

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 \
  .workbuddy/skills/fp-triage-workflow/scripts/triage.py --diagrams 3 --include-kept
python3 -m http.server 8931 --directory results   # open http://127.0.0.1:8931/fp_3d_analysis_1.html
```

Outputs are `results/fp_correlation.json`, `results/fp_3d_analysis_N.html`,
`results/fp_triage_report.md` and `results/fp_triage_summary.json` (gitignored).

## Ordered log-analysis flow (10 skills)

Ten skills run as a **flow** (ordered left-to-right pipeline), each with a
Datadog Log Management / Splunk analogue. The shared deterministic engine is
`sec_event_mcp/logflow.py` (`STAGES`); the ordered machine-readable list is
`.workbuddy/skills/flow-manifest.json`, which WorkBuddy can cross-check against
`~/.workbuddy/skills` and `quick_validate.py`.

| # | Skill | Datadog analogue | Splunk analogue |
| --- | --- | --- | --- |
| 1 | `log-ingest-inventory` | log sources / facets | `\| metadata type=sourcetypes` |
| 2 | `log-schema-normalization` | standard attributes | CIM data models / `props.conf` |
| 3 | `log-quality-audit` | log index quality | `_indextime` lag / `\| dbinspect` |
| 4 | `log-correlation-engine` | log/trace correlation | `transaction` / `stats by` |
| 5 | `log-false-positive-filter` | monitor muting / Downtime | ES notable suppression |
| 6 | `log-anomaly-baseline` | anomaly monitors | ITSI / `\| anomalydetection` |
| 7 | `log-mitre-mapping` | security signals | ES MITRE lookups / risk scores |
| 8 | `log-incident-timeline` | event stream | `timechart` / `transaction` |
| 9 | `log-metrics-dashboard` | dashboard widgets | `stats` / `timechart` |
| 10 | `log-flow-diagram` | service map / pipeline view | data-flow diagrams |

Stage 5 invokes the `fp-correlation-analyst` engine so rulings stay consistent
with the standalone triage skills. Stage 10 draws a flat directed flow diagram
instead of a 3D scene.

```bash
SEC_EVENT_WEB_PASSWORD=<password> python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 .workbuddy/skills/log-flow-diagram/scripts/draw_flow.py
python3 -m http.server 8932 --directory results   # open http://127.0.0.1:8932/logflow_diagram.html
```

Each skill also has `scripts/run_stage.py` (stage 10: `scripts/draw_flow.py`) to
run its own stage and write `results/logflow_<stage>.json`.

### Five-slide deck per skill

`scripts/build_flow_deck.js` builds a 50-slide deck — **five diagram-driven slides
per skill/stage** — from the regenerated flow data and the skill docs:

1. Position and purpose (10-stage pipeline with the current stage highlighted)
2. How it works (numbered process diagram, interpretation and guardrails)
3. Live results (chart from real stage metrics plus four KPI callouts)
4. Vendor mapping (Datadog / canonical stage / Splunk with translation strip)
5. Output and handoff (published JSON contract, next stage, regenerate command)

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
for s in .workbuddy/skills/log-*; do
  f="$s/scripts/run_stage.py"; [ -f "$f" ] || f="$s/scripts/draw_flow.py"
  python3 "$f" >/dev/null
done
python3 .workbuddy/skills/log-flow-diagram/scripts/draw_flow.py
NODE_PATH=<dir-with-pptxgenjs>/node_modules node scripts/build_flow_deck.js
```

Output: `results/logflow_skills_deck.pptx` (generated, gitignored). Requires
`pptxgenjs` on `NODE_PATH`; every number, field name and vendor analogue in the
deck comes from `results/logflow*.json` and `.workbuddy/skills/*/SKILL.md`, so
regenerating the flow regenerates the slides.

### Stage walkthrough events and individual task prompts

`scripts/build_flow_walkthrough.py` curates real events for each of the ten
stages and emits the catalog of **ten individual WorkBuddy task prompts** (one
per skill). It does not create automations; the specs are for manual creation.

```bash
python3 -m sec_event_mcp.logflow --output results/logflow.json
python3 scripts/build_flow_walkthrough.py
```

| Output | Contents |
| --- | --- |
| `results/flow_walkthrough.json` | 10 stages: input, output, required fields, curated real events, expected metrics |
| `results/flow_walkthrough_events.jsonl` | deduplicated walkthrough event set (17 events) |
| `results/workbuddy_task_prompts.json` | 10 task specs: name, skill, cwds, status, recurring rrule, prompt |
| `results/workbuddy_task_prompts.md` | human-readable catalog with full prompts |
| `results/workbuddy_task_prompts.html` | browsable catalog |

Tasks are named `flow-01-log-ingest-inventory` … `flow-10-log-flow-diagram`,
scheduled daily at 10:00–10:45 in 5-minute steps. Every prompt regenerates the
flow, the walkthrough and its own stage output before reporting, walks the stage
with concrete `uid` examples, and enforces the `uid` vs `cursor_id` distinction
plus the no-credentials guard. Generated `results/` files are gitignored.

### Animated HTML report for every skill

`scripts/regenerate_all.py` regenerates the flow, all ten stage skills, the expert
skills, all nine analysis views, and **one self-contained animated HTML report per
installed skill** (`results/<skill>.html`), then asserts coverage from
`results/html_index.json`. It is fully offline and prints no credentials.

```bash
python3 scripts/regenerate_all.py
python3 -m http.server 8933 --directory results   # open http://127.0.0.1:8933/gallery.html
```

Reports are built by `sec_event_mcp/html_report.py`: aurora/gradient effects,
glowing KPI cards with count-up, an explicit **analysis-flow diagram**, animated
SVG node-link graphs, Sankey ribbons, heatmaps, tactic matrices, donuts, radars,
timelines, tables, evidence cards and a click-to-inspect JSON panel. All content
is server-rendered from local logs, so a text-only extractor sees the same data.
Effects can be toggled off and `prefers-reduced-motion` is honored. The topbar
also carries **Replay** (restart every animation), **Focus diagrams** (hide the
detail panels and leave only the diagram sections), **Effects on/off** and
**Reset**.

Every report drops the standard one-size-fits-all template: `theme_for()` in
`sec_event_mcp/html_report.py` derives a unique accent hue and header/panel
geometry from the skill name, plus one of five distinct CSS signature animations
— `RADAR SWEEP` (rotating sweep over rings), `LINK ORBIT` (orbiting nodes),
`RIBBON SHIMMER` (flowing ribbon), `MATRIX PULSE` (grid pulse) and `TIME CASCADE`
(cascade bars). Replay restarts the signature, Focus diagrams hides it and the
detail panels, and Effects on/off honors `prefers-reduced-motion`. The five
diagram reports each get their own signature; the four expert reports are pinned
to four different ones. All CSS is inline and offline.

| New analysis skill | HTML report | What it shows |
| --- | --- | --- |
| `log-malware-analysis` | `results/log-malware-analysis.html` | Malware scenario families, indicator language, tactic matrix, scenario→technique graph, evidence cards |
| `log-mitre-attack-flow` | `results/log-mitre-attack-flow.html` | Observed tactic sequence, ATT&CK matrix, severity split, technique progression graph |
| `log-ai-security-analysis` | `results/log-ai-security-analysis.html` | Deterministic clustering, explainable risk scoring, machine-speed signal families, AI/LLM threat-surface mapping (no model calls) |
| `log-false-positive-checkup` | `results/log-false-positive-checkup.html` | Confusion matrix, precision/recall/F1, benign-reason coverage, ruling rationales |
| `log-hourly-high-relevance` | `results/log-hourly-high-relevance.html` | Weighted hourly relevance gate, per-hour analysis flows, `FREQ=HOURLY` specs in `results/hourly_task_prompts.json` |
| `log-sandbox-binary-analysis` | `results/log-sandbox-binary-analysis.html` | Evidence-only emulation of a sandbox run with a per-process purpose analysis, a real detonation checklist and opt-in ingestion of observed telemetry from an external isolated sandbox; **no binary, sample or command is executed by this project** |
| `log-attack-path-graph` | `results/log-attack-path-graph.html` | Weighted source→host→identity→technique graph and top paths |
| `log-identity-risk-matrix` | `results/log-identity-risk-matrix.html` | User × host heatmap, rankings and tactic radar |
| `log-egress-volume-flow` | `results/log-egress-volume-flow.html` | Proportional connector→scenario→destination volume ribbons |
| `log-threat-intel-references` | `results/log-threat-intel-references.html` | Verified internet reference catalog, coverage maps and citation flows |

The hourly generator scores each hour on high-risk, benign-context,
same-signature and external-destination signals; only hours at or above 40 get an
analysis flow and a task spec. The seeded dataset spans one hour, so one
qualifying hour is shown. Hourly specs are for **manual creation** — the
generator never creates WorkBuddy automations.

The gallery is `results/gallery.html`; the coverage index is
`results/html_index.json`; the manifest `.workbuddy/skills/flow-manifest.json`
lists `html_reports`, `html_renderer`, `html_gallery`, `html_index`,
`reference_catalog`, `reference_helper`, `regenerate_all`, `analysis_views`,
`individual_runs` and `individual_runs_board`.

### Individual skill reruns for the WorkBuddy demonstration

`scripts/run_skills_individually.py` invokes **each of the 24 installed skills
separately** through its own script in its own process (instead of the single
`regenerate_all.py` pass), then calls `python3 -m sec_event_mcp.report_views`
to render the HTML reports. For every invocation it records the exit code, wall
time, stdout/stderr tail, generated report and the matching path in the
WorkBuddy skill store `~/.workbuddy/skills/<skill>`. It is fully offline and
prints no credentials.

```bash
python3 scripts/run_skills_individually.py
python3 -m http.server 8933 --directory results   # open http://127.0.0.1:8933/workbuddy_skill_runs.html
```

Outputs are gitignored, like the rest of `results/`: the self-contained animated
board `results/workbuddy_skill_runs.html`, the machine-readable
`results/workbuddy_skill_runs.json` and the Markdown table
`results/workbuddy_skill_runs.md`. The verified run produced **24/24**
invocations with exit code 0, **24 HTML reports** and **24 skills installed in
the WorkBuddy skill store**. For the live demonstration, 24 one-time automations
named `demo-skill-<skill>` each bind exactly one skill and rerun it individually;
each run reports its KPIs, diagrams, references and one concrete `uid` example.
Those 24 one-time tasks were later consolidated into the five diagram tasks
described below (the old rows are soft-deleted, their results kept). Only the
four expert skills keep individual tasks, described after that section.

### Five consolidated diagram reports and auto-run tasks

`scripts/build_diagram_reports.py` folds the 24 skills into **five** reports, each
driven by exactly one distinct diagram type, so no report repeats another
family's effects. `--only <type>` regenerates just one report, leaving the
five-report index and gallery intact:

```bash
python3 scripts/build_diagram_reports.py                 # all five + index + gallery
python3 scripts/build_diagram_reports.py --only radar   # one auto-run task's report
python3 -m http.server 8933 --directory results        # open http://127.0.0.1:8933/diagram_gallery.html
```

| # | Diagram type | Report | What it shows | Skills |
| --- | --- | --- | --- | --- |
| 1 | `radar` | `results/diagram-radar.html` | Tactic radar split by verdict | 5 |
| 2 | `linkage` | `results/diagram-linkage.html` | Animated connector→scenario→technique node-link graph | 5 |
| 3 | `sankey` | `results/diagram-sankey.html` | Proportional egress ribbons across three layers | 5 |
| 4 | `heatmap` | `results/diagram-heatmap.html` | Verdict × scenario false-positive heatmap | 5 |
| 5 | `timeline` | `results/diagram-timeline.html` | Ordered incident steps with a replayable detonation tail | 4 |

Each report contains **only three clickable chart sections**, with no provenance
table, checkup list or JSON dump: the primary diagram, a **clickable
user-perspective scenario flow** (`source → DB → app → affected → trace`, stepping
through one real event's `uid`, connector, source IP, store, panel route, host and
scenario), and a second different chart type (`bars`, `donut`, `matrix`,
`timeline` or `heatmap`) so no report repeats another family's visuals. Clicking
any node, bar, chip, cell or ribbon opens the inspector with its exact fields.
**Focus diagrams** is on by default (the button reads `Show details`), which hides
the decorative aurora/grid gradients and leaves only the diagrams and KPIs.
`results/diagram_reports.json` keeps the five types, their 24 unique skills (no
duplicates) and the four controls; `results/diagram_<type>.json` holds the data
that used to be printed as a detail panel. Reports are self-contained and
offline, with no external scripts or stylesheets.

The five **auto-run** WorkBuddy automations live in their own space/folder
`sec-event-mcp-5-diagrams` (`/Users/tencent/WorkBuddy/spaces/sec-event-mcp-5-diagrams`),
each named `diagram-auto-<type>`, with its own working directory, its own
`<type>.prompt.md`, a one-time schedule and a distinct `sourceKey` so the
scheduler does not serialize them. Each prompt asks for one short result with its
KPIs, the four controls and one "How it's done" flow diagram of the five task
names; it guards `uid` vs `cursor_id`, never prints credentials and stops with a
one-line note if results are missing or the panel is unreachable. `index.md` in
that folder lists all five.

### Individual expert tasks (creative signatures)

Only the four expert skills get separate individual auto-run tasks, in their own
space/folder `sec-event-mcp-expert-skills`
(`/Users/tencent/WorkBuddy/spaces/sec-event-mcp-expert-skills`). Each task is
named `expert-auto-<skill>`, has its own working directory, its own
`<skill>.prompt.md`, a distinct one-time schedule, and binds just that one skill:

| Expert skill | Signature | Report | Script |
| --- | --- | --- | --- |
| `fp-3d-analysis-diagram` | `RADAR SWEEP` | `results/fp-3d-analysis-diagram.html` | `scripts/draw_3d.py` |
| `fp-correlation-analyst` | `LINK ORBIT` | `results/fp-correlation-analyst.html` | `scripts/correlate.py` |
| `cls-ui-telemetry` | `RIBBON SHIMMER` | `results/cls-ui-telemetry.html` | `scripts/render_html.py` |
| `fp-triage-workflow` | `TIME CASCADE` | `results/fp-triage-workflow.html` | `scripts/triage.py` |

Each prompt runs only that skill's script plus
`python3 -m sec_event_mcp.report_views`, then reports the KPIs, the creative
signature animation, the accent and the four controls. Each expert report also
opens with a clickable user-perspective scenario graph (user → source → DB → app
→ affected → trace) built from a real event, so the demo shows where the source,
data store and app are and traces the `uid` back to its connector and source IP. It asks for one
"How it's done" flow diagram of the four task names and keeps the same `uid` vs
`cursor_id`, no-credentials and stop-with-one-line-note guardrails. `index.md`
in that folder lists all four; the five consolidated diagram tasks and reports
remain in place.

### Internet reference data for every risk and binary

`config/threat_references.json` is a versioned catalog of **23 authoritative public
references** verified with WebSearch/WebFetch on 2026-12-12 — official MITRE
ATT&CK technique pages, NIST SP 800-30 Rev. 1 (risk assessment), NIST SP 800-83
Rev. 1 (malware incident handling), CISA Malware Analysis and Quarantine
Suspicious Files guidance, MITRE ATLAS and the OWASP 2025 Top 10 for LLM apps.
`sec_event_mcp/threat_refs.py` resolves catalog IDs and
`sec_event_mcp/html_report.py` renders clickable citation cards plus plain
citation tables (readable by text-only extractors).

Every report has an "Internet reference data" section. All **101 scored risk
items** in `results/log_ai_security_analysis.json` and all **18 emulated binary
profiles** in `results/log_sandbox_binary_analysis.json` carry resolved reference
IDs and full reference metadata; the 13 observed techniques and all 20 scenarios
are mapped in the catalog. `log-threat-intel-references` documents the whole
catalog, its coverage maps and the reference-to-analysis flow.

The catalog is a static local snapshot: report rendering performs **no network
access**, fetches no samples or binaries, and stores no credentials. External
links open only when the user clicks them; reference data is context for
interpretation and never alters the deterministic scores computed from local
logs. To refresh a source, update its URL, title, summary and `retrieved_at`, then
rerun `python3 scripts/regenerate_all.py`.

### Real sandbox telemetry (opt-in, no local execution)

`sec_event_mcp/real_sandbox.py` reads **observed** detonation telemetry produced
by an external isolated sandbox; it never launches a process, fetches a sample
or opens a connection. Drop attested JSON files into `results/real_sandbox/`
(gitignored) and rerun `python3 scripts/regenerate_all.py`. Each file needs
`sandbox`, `sample_sha256` (a real 64-hex artifact hash), `observed_at`,
`verdict`, an `isolation` object with `isolated_network`, `disposable_snapshot`,
`controlled_egress` and `no_production_credentials` all true, and a non-empty
`processes` list where every entry has `name` and `purpose`:

```json
{
  "sandbox": "isolated-snapshot-vm",
  "sample_sha256": "<64-hex artifact hash>",
  "observed_at": "2026-12-12T21:00:00+08:00",
  "verdict": "suspicious",
  "isolation": {"isolated_network": true, "disposable_snapshot": true,
                "controlled_egress": true, "no_production_credentials": true},
  "processes": [
    {"name": "bash", "pid": 4210, "parent": "nginx", "purpose": "Spawn an interactive shell",
     "technique": "T1059.004", "command_line": "not recorded"}
  ]
}
```

Files without the isolation attestation, a real hash or process telemetry are
rejected with a visible reason. When valid runs exist, the sandbox report shows
an "Observed process telemetry" table, a `REAL TELEMETRY INGESTED` badge and
`real_detonation_performed: true` in `results/log_sandbox_binary_analysis.json`;
otherwise it stays in emulation mode with the real detonation checklist. Supply
only genuine telemetry from your own isolated sandbox — no sample is ever
executed by this project.

## Export / log downloads

The `Export` view (`⤓ Export` in the sidebar, `⤓ Download logs` in the topbar) exists
so browser automation can navigate to a download, click it and analyze the result
without running custom JavaScript. Every link is a plain `<a data-export>` with a
stable `id`, every response has `Content-Disposition: attachment`, and the whole
contract is machine-readable at `GET /api/export/manifest` (also shown in the
`Automation contract` panel and in `window.__EXPORT_CONTRACT__`).

| Endpoint | Formats | Filters |
| --- | --- | --- |
| `/api/export/manifest` | JSON contract | – |
| `/api/export/events` | `jsonl`, `json`, `csv` | `connector`, `verdict` |
| `/api/export/ui-interactions` | `jsonl`, `json`, `csv` | `action`, `view`, `status` |
| `/api/export/cls` | `jsonl`, `json`, `csv` | `query`, `minutes`, `limit` |
| `/api/export/bundle` | `zip` | – |

Stable selectors: `.nav-item[data-view="export"]`, `#view-export`, `#download-btn`,
`#export-manifest`, `a[data-export]`, and link ids `export-events-jsonl`,
`export-events-json`, `export-events-csv`, `export-ui-jsonl`, `export-ui-csv`,
`export-cls-json`, `export-cls-csv`, `export-bundle`.

The CSV event export uses Datadog-style attributes and Splunk index/CIM columns
alongside canonical fields; JSON/JSONL rows keep the platform-native document.
The ZIP bundle contains `events.jsonl`, `events.csv`, `ui_interactions.jsonl`,
`cls_interactions.json`, `status.json`, `manifest.json`, `README.txt` and the four
`reports/*.json` verification reports.

```bash
curl -OJ -u '<user>:<password>' 'http://<public-ip>:8088/api/export/bundle'
curl -OJ -u '<user>:<password>' 'http://<public-ip>:8088/api/export/events?format=csv&verdict=false_positive'
```

Auth is the same Basic auth / session cookie as the rest of the panel; the manifest
contains no credentials. Unauthenticated export requests return 401.

## Datadog-like SIEM console (standalone service)

`siem/` is a **self-contained SIEM** built from the main Datadog Cloud SIEM /
Log Management capabilities researched from Datadog's docs (Cloud SIEM overview,
detection rules, signals/cases, Log Explorer & facets, pipelines, Audit Trail and
RBAC). It runs on the **same server** as the control panel, binds `0.0.0.0` by
default for external access, and needs only the Python standard library
(`sqlite3` + `http.server`), so no new dependency is installed.

```bash
SIEM_WEB_PASSWORD='<strong-password>' ./scripts/start_siem.sh
python3 scripts/test_siem.py                 # exercises every feature over HTTP
```

Open `http://127.0.0.1:8089` (or `http://<public-ip>:8089`) with Basic auth user
`mike`, or use the one-click link
`http://<public-ip>:8089/login?token=<password>` which sets an HttpOnly session
cookie. The service fails closed with 503 if the password env var is unset;
`config/web.auth.env` (gitignored, mode 600) is sourced by the start script.
Settings live in `config/siem.settings.json`, including `upstream_url`, the
WorkBuddy cached MCP path, cached Google OAuth paths, role and data restriction
query. Credentials are never printed or stored in the repository.

| Datadog capability | SIEM implementation |
| --- | --- |
| Log Management / ingest | `POST /api/ingest`, ordered pipelines with remappers, categorizer, GeoIP-lite and OCSF-style normalizer, exclusion/suppression, threat-intel enrichment on ingestion |
| Logging without Limits | `standard` / `flex` / `archive` retention tiers, `/api/logs/archive`, `/api/logs/rehydrate` |
| Log Explorer & facets | Datadog-like query syntax (`service:`, `status:[200 TO 599]`, `@attr:`, negation, `OR`), facets (dimensions + measures), group-by analytics, patterns, saved views, CSV export, SSE Live Tail |
| Detection Rules | Six methods: `threshold`, `new_value`, `anomaly`, `content_anomaly`, `impossible_travel`, `third_party`; real-time evaluation + historical jobs, suppression queries, rule validation (detection-as-code lint), versioned rules |
| Signals Explorer | severity, `open → under_review → archived` state machine, archive reasons (FP rate), assignee, playbook, MITRE tags, MTTD/MTTR, per-rule false-positive rate |
| Case Management | cases grouping signals, notes/timeline, bulk attach, `Declare Incident` escalation into Incident Management |
| Cloud SIEM Overview | coverage, important signals, entity risks, severity distribution, MITRE ATT&CK coverage map, MTTD/MTTR and detection performance |
| Monitors & notifications | log monitors, evaluation, downtime, severity-routed notification rules |
| Threat Intelligence | IOC catalog with category/intention, automatic log enrichment, entity risk scoring |
| Audit Trail | every mutation recorded (actor, action, resource, status, notable diff), filterable, CSV export, and **fed back into the detection engine** as `source:audit` logs |
| RBAC | `admin` / `analyst` / `viewer` permission sets plus a configurable log restriction query |
| Notebooks & Content Packs | investigation notebooks; seeded rules/dashboards/pipelines act as content packs |
| SOAR-ish / AI-adjacent | notification routing, workflow-ready incident timeline, deterministic scoring (no model calls) |

**Connections.** `upstream_url` defaults to `http://127.0.0.1:49684/`; the
upstream connector polls it on startup and on
`POST /api/integrations/upstream/poll`, ingests any JSONL payload it returns and
records health/status in the Integrations view. That port is a WorkBuddy-internal
Electron endpoint that answers 404 to plain requests, so the connector reports
`listening-no-data` rather than inventing data.

**Gmail via the cached WorkBuddy MCP/OAuth store.** `siem/core.py` reads the
WorkBuddy connector cache `~/.workbuddy/mcp.json` (only server names and env key
names), the cached OAuth client file `~/.workbuddy/secrets/google-oauth-credentials.json`
and the cached token file `~/.config/google-calendar-mcp/tokens.json` (Gmail
scopes: labels, modify, send). `POST /api/integrations/gmail/sync` refreshes the
token in memory and ingests Gmail **message metadata** (headers/labels, no body)
as `source:gmail` logs; `POST /api/integrations/gmail/notify-test` is a dry run
that validates the notification wiring without sending mail. If OAuth refresh or
the API is unavailable from this host, the connector reports
`token-refresh-unavailable` / `api-unavailable` and the SIEM keeps working; the
failed refresh record carries an `oauth_error` such as `invalid_grant` plus a
re-authorization remediation in the Integrations view. No credential values are
ever logged or printed. The cached OAuth client is a Testing-mode app with a
7-day refresh token, so when it expires run `python3 scripts/gmail_reauth.py`
and open the printed `http://127.0.0.1:8791/start` link in a browser signed in
to the Google account. The helper runs a loopback OAuth redirect server,
exchanges the authorization code with the cached client credentials, writes the
renewed token file back with mode 600 and prints only status fields. Then call
`POST /api/integrations/gmail/sync` again. On the VM the same two cached files
live under `/root/.workbuddy/secrets/` and `/root/.config/google-calendar-mcp/`
as mode-600 VM-only files outside the repository; they are never committed.
Verified: sync returns `status: connected` and ingests message metadata as
`source:gmail` logs on both the local and external instances.

**WorkBuddy MCP bridge.** `/mcp` implements JSON-RPC `initialize`, `tools/list`
and `tools/call`, exposing `siem_search_logs`, `siem_log_analytics`,
`siem_list_signals`, `siem_triage_signal`, `siem_create_case`, `siem_ingest`,
`siem_gmail_sync`, `siem_overview` and `siem_detect`. Copy the server entry from
`mcp.siem.example.json` into your MCP client config (Authorization header only,
no password in the repository). The UI lists the cached WorkBuddy MCP servers and
the SIEM MCP tools in the Integrations view.

**External deployment.** The service is deployed alongside the existing control
panel on the VM at `http://43.173.160.204:8089/` (Basic auth user `mike`,
credentials from VM-only `config/web.auth.env`), started with
`bash scripts/start_siem.sh`. `python3 scripts/test_siem.py` exercises 82 features
over HTTP, including the MCP bridge, live tail and the investigation views; both
the local and VM runs report `82 passed · 0 failed`.

## Investigation views and 10 scenario packs

`siem/scenarios.py` generates **10 deterministic, distinct synthetic scenario
packs** (610 events total) for preloading, so every investigation feature can be
shown with real correlation data. Each pack has its own case type, architecture
diagram, traceback chain, impacted assets, malware metadata, MITRE ATT&CK stages,
7-phase cyber kill chain, IOC set and **visual theme** (`body[data-theme=…]` in
`web/siem.css`), applied automatically when the pack is preloaded.

| Scenario | Case type | Theme |
| --- | --- | --- |
| `ransomware-outbreak` | Endpoint / Impact | `ember` |
| `supply-chain-trojan` | Supply Chain | `violet` |
| `credential-stuffing` | Identity | `cyan` |
| `lateral-movement` | Network | `azure` |
| `data-exfiltration` | Data Loss | `gold` |
| `dns-tunneling` | Command and Control | `teal` |
| `insider-threat` | Insider | `rose` |
| `cloud-metadata-abuse` | Cloud | `indigo` |
| `phishing-to-malware` | Email | `lime` |
| `webshell-persistence` | Web | `crimson` |

Five new console views (`INVESTIGATE` nav group): **Correlation Radar** (SVG
linkage graph of users, hosts, IPs, assets, techniques and malware families with
risk/infection highlighting), **Traceback** (zone architecture diagram, ordered
attack path, event trail and "what's infected" table with per-asset trace),
**Malware Analysis** (synthetic profiles, families, hashes, behaviors, techniques
and indicators), **Kill Chain** (14 ATT&CK tactics plus 7 cyber-kill-chain phases
with technique coverage and evidence), and **Scenario Packs** (10 cards with
one-click idempotent preload and theme switch).

New API: `GET /api/scenarios`, `GET /api/scenarios/<id>`,
`POST /api/scenarios/<id>/preload`, `GET /api/correlation/radar`,
`GET /api/correlation/architecture`, `GET /api/correlation/traceback`,
`GET /api/malware`, `GET /api/killchain`. All accept an optional `?scenario=<id>`
and default to the active pack. The MCP bridge exposes 13 tools, adding
`siem_scenarios`, `siem_correlation_radar`, `siem_traceback` and
`siem_kill_chain`. Preload is idempotent (unique `uid` deduplication), creates one
case per pack, evaluates detection rules and records an audit event.

**Safety:** every pack is synthetic metadata. No sample, binary or malware is
executed, downloaded or detonated on the host; profile attestations state this
explicitly. Real detonation remains exclusive to an external attested isolated
sandbox.

## Notes

* All events are synthetic; no real user, host or incident data is used.
* Queues are plain JSONL with file locking, so every transport of a connector sees
  the same events and polling is restartable via `since_id`.
* No credentials are stored in this repository.
