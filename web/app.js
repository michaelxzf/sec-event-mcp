/* Security Event MCP control panel — vanilla JS, no external dependencies. */
const $ = (s) => document.querySelector(s);
const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));
let CONFIG = null;
let STATUS = null;

const TITLES = {
  dashboard: ['Dashboard', 'Live state of the MCP security event generators'],
  settings: ['Settings', 'Every configured setting in config/settings.json'],
  connectors: ['Connectors', 'Formats, endpoints, tools, schemas and scenarios'],
  generate: ['Generate', 'Create labelled security events through MCP tools'],
  poll: ['Poll', 'Poll queues over stdio, SSE or streamable-http'],
  flow: ['Poll Flow', 'Live MCP protocol conversation and cursor-based polling'],
  events: ['Events', 'Browse the generated dataset and native documents'],
  tests: ['Tests & Reports', 'Run the verification suite and inspect reports'],
  cls: ['CLS', 'Auto-stream security events to Tencent Cloud CLS and query via MCP'],
  activity: ['Activity', 'Measured UI interactions, stored locally and in CLS'],
  export: ['Export', 'Download logs for offline or automated analysis'],
  servers: ['Servers & Logs', 'Manage connector processes and inspect their logs'],
};

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
const json = (v) => JSON.stringify(v, null, 2);
const badge = (v) => `<span class="badge ${v === 'true_positive' ? 'genuine' : 'false'}">${v === 'true_positive' ? 'genuine' : 'false positive'}</span>`;

/* ---------- interaction telemetry (metadata only, never form values) ---------- */
const TELEMETRY = {session: '', queue: [], timer: null};
try {
  TELEMETRY.session = sessionStorage.getItem('sec_ui_session') || '';
  if (!TELEMETRY.session) {
    TELEMETRY.session = 's-' + Math.random().toString(36).slice(2, 10);
    sessionStorage.setItem('sec_ui_session', TELEMETRY.session);
  }
} catch (err) { TELEMETRY.session = 's-anonymous'; }
const currentView = () => $('.nav-item.active')?.dataset.view || 'dashboard';
function track(action, target, extra = {}) {
  TELEMETRY.queue.push({client_ts: new Date().toISOString(), session_id: TELEMETRY.session,
    view: currentView(), action, target, status: 'ok', duration_ms: 0, detail: '', ...extra});
  if (TELEMETRY.queue.length >= 50) { flushTelemetry(); return; }
  if (!TELEMETRY.timer) TELEMETRY.timer = setTimeout(() => flushTelemetry(), 1000);
}
function flushTelemetry(useBeacon = false) {
  clearTimeout(TELEMETRY.timer); TELEMETRY.timer = null;
  const events = TELEMETRY.queue.splice(0, 200);
  if (!events.length) return;
  const body = JSON.stringify({events});
  if (useBeacon && navigator.sendBeacon) {
    navigator.sendBeacon('/api/ui/events', new Blob([body], {type: 'application/json'}));
    return;
  }
  fetch('/api/ui/events', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body, keepalive: true}).catch(() => {});
}
function elementLabel(el) {
  const label = el.id || el.dataset.test || el.dataset.clsAction || el.dataset.server ||
    el.dataset.view || el.dataset.mcpTool || (el.textContent || '').trim() || el.tagName.toLowerCase();
  return String(label).slice(0, 160);
}

async function api(path, options = {}) {
  const started = performance.now();
  const label = `${options.method || 'GET'} ${String(path).split('?')[0]}`;
  const elapsed = () => Math.round(performance.now() - started);
  try {
    const res = await fetch(path, options);
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.detail || `${res.status} ${res.statusText}`);
    track('api', label, {duration_ms: elapsed()});
    return body;
  } catch (err) {
    track('api', label, {duration_ms: elapsed(), status: 'error', detail: String(err.message || err).slice(0, 160)});
    throw err;
  }
}
function post(path, body) {
  return api(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})});
}
document.addEventListener('click', (e) => {
  const el = e.target.closest('button, a, .mcp-tool, .flow-step, tr.clickable');
  if (el && !el.classList.contains('nav-item')) track('click', elementLabel(el));
}, true);
document.addEventListener('submit', (e) => track('submit', elementLabel(e.target)), true);
window.addEventListener('pagehide', () => flushTelemetry(true));
function toast(message, isError = false) {
  const el = $('#toast');
  el.textContent = message;
  el.className = `toast show${isError ? ' error' : ''}`;
  clearTimeout(el.timer);
  el.timer = setTimeout(() => { el.className = 'toast'; }, 3600);
}
function busy(button, flag) {
  if (button) button.disabled = flag;
}
function getPath(obj, path) {
  return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}
function setPath(obj, path, value) {
  const keys = path.split('.');
  let cur = obj;
  for (const key of keys.slice(0, -1)) cur = cur[key];
  cur[keys.at(-1)] = value;
}
const settings = () => CONFIG.settings;

/* ---------- navigation ---------- */
$$('.nav-item').forEach((btn) => btn.addEventListener('click', () => {
  $$('.nav-item').forEach((b) => b.classList.remove('active'));
  $$('.view').forEach((v) => v.classList.remove('active'));
  btn.classList.add('active');
  $(`#view-${btn.dataset.view}`).classList.add('active');
  const [title, subtitle] = TITLES[btn.dataset.view];
  $('#view-title').textContent = title;
  $('#view-subtitle').textContent = subtitle;
  track('view', btn.dataset.view, {view: btn.dataset.view});
}));
$('#refresh-btn').addEventListener('click', () => refreshAll(true));

/* ---------- config-driven settings form ---------- */
function settingsGroups(s) {
  const text = (path) => ({path, type: 'text'});
  const num = (path) => ({path, type: 'number'});
  const csv = (path) => ({path, type: 'csv'});
  const groups = [{
    title: 'General', hint: 'Project identity, paths, binding and MCP surface',
    fields: [text('project'), text('version'), text('github_repo'), text('host'),
      text('data_dir'), text('results_dir'), text('pids_dir'), num('seed'),
      text('web.host'), num('web.port'), text('web.public_url'),
      {path: 'web.auth.enabled', type: 'bool'}, text('web.auth.username'),
      csv('transports'), csv('tools'), csv('resources')],
  }];
  for (const [name, cfg] of Object.entries(s.connectors)) {
    groups.push({
      title: `Connector · ${name}`, hint: cfg.format,
      fields: [
        {path: `connectors.${name}.enabled`, type: 'bool'},
        text(`connectors.${name}.name`), text(`connectors.${name}.title`),
        text(`connectors.${name}.format`), text(`connectors.${name}.index`),
        {path: `connectors.${name}.transport`, type: 'select', options: s.transports},
        num(`connectors.${name}.port`), num(`connectors.${name}.sse_port`),
      ],
    });
  }
  const gen = ['total', 'false_positive', 'true_positive'].map((k) => ({path: `generation.${k}`, type: 'number', derived: k === 'true_positive'}));
  for (const name of Object.keys(s.connectors)) {
    gen.push(num(`generation.plan.${name}`), num(`generation.false_positive_per_connector.${name}`));
  }
  groups.push({title: 'Generation', hint: 'Exact dataset split; true_positive is derived', fields: gen});
  const poll = [num('polling.default_limit')];
  for (const name of Object.keys(s.connectors)) {
    poll.push(num(`polling.page_sizes.${name}`),
      {path: `polling.transports.${name}`, type: 'select', options: s.transports});
  }
  groups.push({title: 'Polling', hint: 'Transport and page size used by the final test', fields: poll});
  groups.push({title: 'Tencent Cloud CLS', hint: 'Auto-stream and MCP query settings', fields: [
    {path: 'cls.enabled', type: 'bool'}, text('cls.region'), text('cls.endpoint'),
    text('cls.logset_name'), text('cls.topic_name'), text('cls.topic_id'),
    num('cls.period'), text('cls.source'), {path: 'cls.auto_stream', type: 'bool'},
    num('cls.poll_interval_seconds'), num('cls.batch_size'), text('cls.state_file'),
    num('cls.mcp.port'), text('cls.mcp.package'),
  ]});
  groups.push({title: 'UI interaction telemetry', hint: 'Local JSONL store and CLS auto-stream settings', fields: [
    {path: 'ui_telemetry.enabled', type: 'bool'}, text('ui_telemetry.file'),
    num('ui_telemetry.batch_size'), num('ui_telemetry.flush_ms'),
    {path: 'ui_telemetry.capture_api', type: 'bool'},
  ]});
  return groups;
}

function renderSettingsForm() {
  const s = settings();
  $('#settings-form').innerHTML = settingsGroups(s).map((group) => `
    <div class="settings-group">
      <h3>${esc(group.title)}</h3><p class="hint">${esc(group.hint)}</p>
      ${group.fields.map((f) => {
        const value = getPath(s, f.path);
        const common = `data-path="${esc(f.path)}" data-type="${f.type}" ${f.derived ? 'disabled' : ''}`;
        let input;
        if (f.type === 'bool') input = `<input type="checkbox" ${common} ${value ? 'checked' : ''}>`;
        else if (f.type === 'select') input = `<select ${common}>${f.options.map((o) => `<option ${o === value ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
        else if (f.type === 'number') input = `<input type="number" ${common} value="${esc(value)}">`;
        else input = `<input type="text" ${common} value="${esc(f.type === 'csv' ? value.join(', ') : value)}">`;
        return `<div class="field"><label>${esc(f.path)}</label>${input}</div>`;
      }).join('')}
    </div>`).join('');
}

function collectSettings() {
  const next = JSON.parse(JSON.stringify(settings()));
  $$('#settings-form [data-path]').forEach((el) => {
    if (el.disabled) return;
    const type = el.dataset.type;
    let value;
    if (type === 'bool') value = el.checked;
    else if (type === 'number') value = Number(el.value);
    else if (type === 'csv') value = el.value.split(',').map((x) => x.trim()).filter(Boolean);
    else value = el.value;
    setPath(next, el.dataset.path, value);
  });
  return next;
}

$('#save-settings').addEventListener('click', async (e) => {
  busy(e.target, true);
  try {
    CONFIG = await api('/api/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(collectSettings())});
    await refreshAll();
    toast('Settings saved. Restart servers if ports or transports changed.');
  } catch (err) { toast(err.message, true); }
  busy(e.target, false);
});
$('#defaults-btn').addEventListener('click', async () => {
  try { CONFIG = await post('/api/config/reset'); await refreshAll(); toast('Default settings restored.'); }
  catch (err) { toast(err.message, true); }
});
$('#raw-toggle').addEventListener('click', () => {
  const card = $('#raw-card');
  card.classList.toggle('hidden');
  if (!card.classList.contains('hidden')) $('#raw-json').value = json(settings());
  $('#raw-toggle').textContent = card.classList.contains('hidden') ? 'View raw JSON' : 'Hide raw JSON';
});
$('#save-raw').addEventListener('click', async () => {
  try {
    CONFIG = await api('/api/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: $('#raw-json').value});
    await refreshAll();
    $('#raw-json').value = json(settings());
    toast('Raw JSON saved.');
  } catch (err) { toast(err.message, true); }
});

/* ---------- dashboard ---------- */
function renderDashboard() {
  const s = settings();
  const derived = CONFIG.derived;
  const connectors = STATUS.connectors;
  const online = connectors.filter((c) => c.online).length;
  const totals = STATUS.totals;
  $('#kpis').innerHTML = [
    ['Connectors online', `${online}/${connectors.length}`, derived.transports.length + ' MCP transports', 'accent'],
    ['Events in queues', totals.total, `configured dataset: ${s.generation.total}`, ''],
    ['Genuine', totals.by_verdict.true_positive || 0, 'true positive / 2 of 3', 'green'],
    ['False positive', totals.by_verdict.false_positive || 0, 'benign / 1 of 3', 'amber'],
  ].map(([label, value, sub, cls]) => `<div class="kpi ${cls}"><div class="label">${label}</div><div class="value">${esc(value)}</div><div class="sub">${esc(sub)}</div></div>`).join('');

  const fp = totals.by_verdict.false_positive || 0;
  const tp = totals.by_verdict.true_positive || 0;
  const total = Math.max(1, fp + tp);
  $('#split-bar').innerHTML = `<div class="genuine" style="width:${tp / total * 100}%"></div><div class="false" style="width:${fp / total * 100}%"></div>`;
  $('#split-label').textContent = `${fp} FP / ${tp} genuine`;
  $('#split-note').textContent = `Configured target: ${s.generation.false_positive} false positive (1/3) and ${s.generation.true_positive} genuine (2/3) out of ${s.generation.total}.`;

  const summary = {
    host: s.host, web: `${s.web.host}:${s.web.port}`, public_url: s.web.public_url,
    'web.auth': `${s.web.auth.enabled ? 'enabled' : 'disabled'} (${s.web.auth.username})`, seed: s.seed,
    data_dir: s.data_dir, results_dir: s.results_dir, pids_dir: s.pids_dir,
    'generation.total': s.generation.total,
    'generation.false_positive': s.generation.false_positive,
    'generation.true_positive': s.generation.true_positive,
    'polling.default_limit': s.polling.default_limit,
    transports: s.transports.join(', '), tools: `${s.tools.length} tools`,
    resources: s.resources.join(', '), version: derived.version,
    config_path: derived.config_path, github_repo: s.github_repo,
  };
  $('#config-summary').innerHTML = Object.entries(summary).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join('');
  $('#config-path-tag').textContent = Object.keys(summary).length + ' settings';

  $('#status-table').innerHTML = `<thead><tr><th>Connector</th><th>Schema</th><th>Transport</th><th>Port</th><th>Status</th><th>Tools</th><th>Queue</th><th>Split</th></tr></thead><tbody>${
    connectors.map((c) => `<tr><td><b>${esc(c.name)}</b><div class="muted">${esc(c.server_name)}</div></td>
      <td class="muted">${esc(c.format)}</td><td class="mono">${esc(c.transport)}</td><td class="mono">${c.port}</td>
      <td><span class="badge ${c.online ? 'online' : 'offline'}">${c.online ? 'online' : 'offline'}</span></td>
      <td>${c.tools.length}</td><td>${c.queue.total}</td>
      <td>${c.queue.by_verdict.true_positive || 0} / ${c.queue.by_verdict.false_positive || 0}</td></tr>`).join('')
  }</tbody></table>`;

  $('#launch-chips').innerHTML = derived.launch_plan.map((p) => `<div class="chip"><b>${esc(p.name)}</b> : ${p.port}<span>${esc(p.connector)} · ${esc(p.transport)}</span></div>`).join('');
  const link = $('#public-link');
  link.href = STATUS.public_url || '#';
  link.textContent = STATUS.public_url ? `public: ${STATUS.public_url.replace(/^https?:\/\//, '')} ↗` : 'loopback only';
  const live = $('#live-indicator');
  live.className = `live ${online ? 'ok' : ''}`;
  live.innerHTML = `<span class="dot"></span> ${online} / ${connectors.length} connectors online`;
}

/* ---------- connectors ---------- */
function renderConnectors() {
  const s = settings();
  const d = CONFIG.derived;
  $('#connector-cards').innerHTML = Object.entries(s.connectors).map(([name, cfg]) => {
    const schema = d.schemas[name];
    const rows = [
      ['enabled', cfg.enabled], ['MCP name', cfg.name], ['format', cfg.format], ['index', cfg.index],
      ['transport', cfg.transport], ['streamable-http port', cfg.port], ['sse port', cfg.sse_port],
      ['polling transport', s.polling.transports[name]], ['page size', s.polling.page_sizes[name]],
      ['generation plan', `${s.generation.plan[name]} (${s.generation.false_positive_per_connector[name]} FP)`],
      ['queue file', d.queue_files[name]],
    ];
    return `<div class="detail-card"><h3>${esc(name)}</h3><div class="sub">${esc(cfg.title)}</div>
      ${rows.map(([k, v]) => `<div class="row"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}
      <div class="row"><span>tools</span><b>${esc(s.tools.join(', '))}</b></div>
      ${Object.entries(d.endpoints[name]).map(([t, url]) => `<div class="row"><span>${esc(t)}</span><b>${esc(url)}</b></div>`).join('')}
      <div class="field-list">${schema.top_level_fields.map((f) => `<span>${esc(f)}</span>`).join('')}</div>
    </div>`;
  }).join('');

  $('#scenario-catalog').innerHTML = Object.entries(d.scenarios).map(([verdict, items]) => `
    <div class="detail-card"><h3>${verdict === 'true_positive' ? 'Genuine (true positive)' : 'False positive'}</h3>
      <div class="sub">${items.length} scenarios · ${verdict === 'true_positive' ? 'real malicious activity' : 'benign, alert-like activity'}</div>
      <div class="scenario-list">${items.map((it) => `<div class="scenario"><b>${esc(it.name)}</b> <span class="muted">${esc(it.technique || '')} · ${esc(it.category)}</span>
        <p>${esc(it.description)}</p>${it.benign_reason ? `<p style="color:var(--false)">Why benign: ${esc(it.benign_reason)}</p>` : ''}</div>`).join('')}</div>
    </div>`).join('');
}

function fillSelect(selector, values, selected) {
  const el = $(selector);
  if (!el) return;
  el.innerHTML = values.map((v) => `<option value="${esc(v)}" ${v === selected ? 'selected' : ''}>${esc(v)}</option>`).join('');
}
function fillControls() {
  const s = settings();
  const names = Object.keys(s.connectors);
  fillSelect('#gen-connector', names);
  fillSelect('#poll-connector', names);
  fillSelect('#gen-transport', s.transports, s.connectors[names[0]].transport);
  fillSelect('#poll-transport', s.transports, s.polling.transports[names[0]]);
  fillSelect('#event-filters [name=connector]', ['', ...names]);
  $('#gen-seed').value = s.seed;
  $('#poll-limit').value = s.polling.default_limit;
  $('#poll-tag').textContent = `${s.transports.length} transports available`;
  $('#github-link').href = s.github_repo;
  $('#foot-version').textContent = CONFIG.derived.version;
  $('#generation-plan').innerHTML = `<div class="kv">${Object.entries({
    'generation.total': s.generation.total, 'generation.false_positive': s.generation.false_positive,
    'generation.true_positive': s.generation.true_positive, seed: s.seed,
    ...Object.fromEntries(names.flatMap((n) => [
      [`plan.${n}`, `${s.generation.plan[n]} events`],
      [`false_positive.${n}`, s.generation.false_positive_per_connector[n]],
    ])),
  }).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join('')}</div>`;
}
$('#gen-connector').addEventListener('change', (e) => {
  fillSelect('#gen-transport', settings().transports, settings().connectors[e.target.value].transport);
});
$('#poll-connector').addEventListener('change', (e) => {
  fillSelect('#poll-transport', settings().transports, settings().polling.transports[e.target.value]);
});

/* ---------- generate ---------- */
function formObject(form) {
  const data = {};
  new FormData(form).forEach((value, key) => { data[key] = value; });
  $$('input[type=checkbox]', form).forEach((el) => { data[el.name] = el.checked; });
  return data;
}
$('#generate-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = formObject(e.target);
  try {
    const result = await post('/api/generate', body);
    $('#generate-result').textContent = json(result.stats || result);
    await refreshStatus();
    toast(`Generated ${result.generated} events on ${result.connector}.`);
  } catch (err) { $('#generate-result').textContent = err.message; toast(err.message, true); }
});
$('#gen-one').addEventListener('click', async () => {
  try {
    const body = formObject($('#generate-form'));
    const result = await post('/api/event', {connector: body.connector, transport: body.transport, seed: Number(body.seed)});
    $('#generate-result').textContent = json(result);
    await refreshStatus();
    toast(`Generated ${result.verdict} event.`);
  } catch (err) { toast(err.message, true); }
});
$('#gen-reset').addEventListener('click', async () => {
  try {
    const body = formObject($('#generate-form'));
    const result = await post('/api/reset', {connector: body.connector, transport: body.transport});
    $('#generate-result').textContent = json(result);
    await refreshStatus();
    toast('Queue cleared.');
  } catch (err) { toast(err.message, true); }
});
$('#run-dataset').addEventListener('click', () => runTest('generate100', '#dataset-output'));

/* ---------- polling and events ---------- */
function eventTable(target, rows, emptyMessage) {
  if (!rows.length) { $(target).innerHTML = `<tbody><tr><td class="muted">${esc(emptyMessage)}</td></tr></tbody>`; return; }
  $(target).innerHTML = `<thead><tr><th>Event UID</th><th>Connector</th><th>Verdict</th><th>Scenario</th><th>Generated at</th></tr></thead><tbody>${
    rows.map((r, i) => `<tr class="clickable" data-index="${i}"><td class="mono">${esc(r.uid)}</td><td>${esc(r.connector)}</td>
      <td>${badge(r.verdict)}</td><td class="mono">${esc(r.scenario)}</td><td class="muted">${esc(r.generated_at)}</td></tr>`).join('')
  }</tbody></table>`;
}
function wireDetail(target, detail, rows) {
  $$(target + ' tbody tr.clickable').forEach((tr) => tr.addEventListener('click', () => {
    const ev = rows[Number(tr.dataset.index)];
    $$(target + ' tbody tr').forEach((x) => x.style.background = '');
    tr.style.background = 'var(--card-2)';
    const envelope = {...ev, id: undefined, event: undefined};
    envelope.cursor_id = ev.cursor_id ?? ev.id;
    $(detail).textContent = `${json(envelope)}\n\n--- native ${ev.connector} document ---\n${json(ev.event)}`;
  }));
}
$('#poll-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = formObject(e.target);
  try {
    const result = await post('/api/poll', body);
    $('#poll-summary').textContent = `${result.count} events via ${result.transport} (${result.mode}), next_since_id=${result.next_since_id ?? '–'}, remaining=${result.remaining ?? '–'}`;
    eventTable('#poll-table', result.events, 'No events matched this poll.');
    wireDetail('#poll-table', '#poll-detail', result.events);
    toast(`Polled ${result.count} events.`);
  } catch (err) { $('#poll-summary').textContent = err.message; toast(err.message, true); }
});
$('#event-filters').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = formObject(e.target);
  try {
    const q = new URLSearchParams(body).toString();
    const result = await api(`/api/events?${q}`);
    const cap = Math.max(1, Number(body.limit) || result.limit || 50);
    const rows = result.items.slice(0, cap);
    $('#events-summary').textContent = `${result.total} matching events · ${result.by_verdict.true_positive || 0} genuine · ${result.by_verdict.false_positive || 0} false positive · showing ${rows.length} of ${result.total}`;
    $('#events-tag').textContent = `${rows.length} row${rows.length === 1 ? '' : 's'} · limit ${cap}`;
    eventTable('#events-table', rows, 'No events found.');
    wireDetail('#events-table', '#events-detail', rows);
  } catch (err) { toast(err.message, true); }
});
$('#event-limit').addEventListener('change', () => {
  const el = $('#event-limit');
  const value = Math.min(Math.max(Number(el.value) || 1, Number(el.min) || 1), Number(el.max) || 200);
  el.value = String(value);
  $('#event-filters').requestSubmit();
});

/* ---------- live MCP poll flow demo ---------- */
function stepDetail(step) {
  const r = step.response;
  if (step.phase === 'poll_events') return `count=${r.count} next_since_id=${r.next_since_id} remaining=${r.remaining}${r.first_event ? ` · first=${r.first_event.scenario}` : ''}`;
  if (step.phase === 'initialize') return `protocol=${r.protocolVersion} server=${r.serverInfo.name}`;
  if (step.phase === 'tools/list') return `${r.count} tools discovered`;
  if (step.phase === 'resources/read') return `${r.count} events via resource`;
  if (step.phase === 'stats') return `total=${r.total} ${esc(JSON.stringify(r.by_verdict))}`;
  return `status=${r.status} · ${r.total} events · ${esc(r.transports_used.join(', '))}`;
}
function renderFlow(report) {
  const counts = report.phases.map((p) => ({phase: p, count: report.steps.filter((s) => s.phase === p).length}));
  $('#flow-diagram').innerHTML = counts.map((c, i) => `${i ? '<span class="flow-arrow">→</span>' : ''}
    <div class="flow-node"><b>${esc(c.phase)}</b><span>${c.count} call${c.count === 1 ? '' : 's'}</span></div>`).join('');
  const t = report.totals;
  $('#flow-summary').innerHTML = `<b style="color:${t.status === 'pass' ? 'var(--genuine)' : 'var(--danger)'}">${esc(t.status.toUpperCase())}</b> · ${t.total} events · ${t.false_positive} false positive + ${t.true_positive} genuine · ${esc(t.transports_used.join(' / '))} · ${report.steps.length} MCP steps · ${report.duration_ms} ms`;
  $('#flow-steps-tag').textContent = `${report.steps.length} steps`;
  const phaseClass = {poll_events: 'poll', 'resources/read': 'resource', reconcile: 'reconcile'};
  $('#flow-steps').innerHTML = report.steps.map((s) => `<div class="flow-step ${phaseClass[s.phase] || ''}" data-step="${s.index}">
    <div class="num">${s.index}</div>
    <div><div class="method">${esc(s.method)} <span class="muted">→ ${esc(s.connector)}/${esc(s.transport)}</span></div>
      <div class="detail">${stepDetail(s)}</div><div class="meta">${esc(s.note)}</div></div>
    <div class="ms">${s.duration_ms} ms</div></div>`).join('');
  $$('.flow-step').forEach((el) => el.addEventListener('click', () => {
    const s = report.steps[Number(el.dataset.step) - 1];
    $$('.flow-step').forEach((x) => x.style.borderColor = '');
    el.style.borderColor = 'var(--accent)';
    $('#flow-detail').textContent = json({step: s.index, method: s.method, connector: s.connector,
      transport: s.transport, request: s.request, response: s.response, note: s.note, duration_ms: s.duration_ms});
  }));
  $('#cursor-chains').innerHTML = Object.entries(report.connectors).map(([name, c]) => `
    <div class="chain"><h3>${esc(name)} <span class="muted">· ${esc(c.transport)} · ${c.pages} page(s) · ${c.events} events</span></h3>
      <div class="chain-row">${c.cursor_chain.map((p, i) => `${i ? '<span class="chain-arrow">→</span>' : ''}
        <div class="chain-node">since_id=<b>${p.since_id}</b> limit=${p.limit}<br>count=<b>${p.count}</b> next=<b>${p.next_since_id}</b> remaining=${p.remaining}</div>`).join('')}</div>
    </div>`).join('');
  $('#flow-detail').textContent = json({status: report.status, totals: report.totals, phases: report.phases});
}
$('#run-demo').addEventListener('click', async (e) => {
  busy(e.target, true);
  $('#flow-steps').textContent = 'Running live MCP poll demo...';
  try {
    const report = await post('/api/poll/demo');
    renderFlow(report);
    toast(`MCP poll demo ${report.status}: ${report.steps.length} steps, ${report.totals.total} events.`);
    await loadReports();
  } catch (err) {
    $('#flow-steps').textContent = err.message;
    toast(err.message, true);
  }
  busy(e.target, false);
});

/* ---------- Tencent Cloud CLS ---------- */
let CLS_DATA = null;
function renderClsInfo(data) {
  CLS_DATA = data;
  const s = data.status, c = data.config;
  $('#cls-kpis').innerHTML = [
    ['Uploaded to CLS', s.uploaded, 'events since first run', 'accent'],
    ['Pending events', s.pending, `${s.runs} stream runs`, ''],
    ['Auto-stream', s.auto_stream ? 'ON' : 'OFF', `every ${s.poll_interval_seconds}s · batch ${s.batch_size}`, 'green'],
    ['MCP query tools', (data.official_mcp.tools.length || 0) + (data.first_party_mcp.tools.length || 0),
      'official + first-party', 'amber'],
  ].map(([label, value, sub, cls]) => `<div class="kpi ${cls}"><div class="label">${label}</div><div class="value">${esc(value)}</div><div class="sub">${esc(sub)}</div></div>`).join('');
  const kv = {
    region: s.region, endpoint: s.endpoint, topic_name: c.topic_name, topic_id: s.topic_id,
    credentials: s.credentials ? 'configured (config/cls.env)' : 'missing',
    last_run: s.last_run || '–', last_upload: s.last_upload || '–',
    last_error: s.last_error || 'none',
    cursors: Object.entries(s.cursors).map(([k, v]) => `${k}=${v}`).join(', ') || '–',
    queues: Object.entries(s.queues).map(([k, v]) => `${k}:${v.queued} queued`).join(' · '),
    official_mcp: data.official_mcp.url, first_party_mcp: data.first_party_mcp.url,
  };
  $('#cls-config').innerHTML = Object.entries(kv).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join('');
  $('#cls-mcp-info').innerHTML = [['Official Tencent cls-mcp-server', data.official_mcp],
    ['First-party CLS query connector', data.first_party_mcp]].map(([title, m]) => `
    <div class="detail-card" style="margin-bottom:14px"><h3>${esc(title)}</h3>
      <div class="sub">${esc(m.url)} · <span class="badge ${m.online ? 'online' : 'offline'}">${m.online ? 'online' : 'offline'}</span></div>
      <div class="field-list">${m.tools.map((t, i) => `<span class="mcp-tool" data-mcp="${esc(title)}" data-index="${i}" style="cursor:pointer">${esc(t.name)}</span>`).join('') || esc(m.error || 'no tools')}</div>
    </div>`).join('');
  $$('.mcp-tool').forEach((el) => el.addEventListener('click', () => {
    const m = el.dataset.mcp.startsWith('Official') ? data.official_mcp : data.first_party_mcp;
    $('#cls-detail').textContent = json(m.tools[Number(el.dataset.index)]);
  }));
}
async function loadCls() {
  try { renderClsInfo(await api('/api/cls/status')); }
  catch (err) { toast(err.message, true); }
}
function clsResultsTable(result) {
  const rows = result.results || [];
  if (!rows.length) { $('#cls-query-table').innerHTML = '<tbody><tr><td class="muted">No logs matched.</td></tr></tbody>'; return; }
  $('#cls-query-table').innerHTML = `<thead><tr><th>Time</th><th>Connector</th><th>Verdict</th><th>Scenario</th><th>Message</th></tr></thead><tbody>${
    rows.map((r, i) => { const l = r.log || {}; return `<tr class="clickable" data-i="${i}"><td class="mono">${esc(r.time)}</td>
      <td>${esc(l.connector)}</td><td>${badge(l.verdict)}</td><td class="mono">${esc(l.scenario)}</td>
      <td class="muted">${esc(String(l.message || '').slice(0, 80))}</td></tr>`; }).join('')
  }</tbody></table>`;
  $$('#cls-query-table tr.clickable').forEach((tr) => tr.addEventListener('click', () => {
    $('#cls-detail').textContent = json(rows[Number(tr.dataset.i)].log);
  }));
}
$('#cls-query-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = formObject(e.target);
  try {
    const r = await post('/api/cls/query', body);
    $('#cls-query-summary').textContent = `${r.count} results for "${r.query}" · topic ${r.topic_id}${r.analysis.length ? ` · ${r.analysis.length} analysis rows` : ''}`;
    clsResultsTable(r);
    $('#cls-detail').textContent = json({query: r.query, from: r.from, to: r.to, analysis: r.analysis});
  } catch (err) { $('#cls-query-summary').textContent = err.message; toast(err.message, true); }
});
$('#cls-mcp-query').addEventListener('click', async () => {
  const body = formObject($('#cls-query-form'));
  try {
    const r = await post('/api/cls/mcp/query', body);
    $('#cls-query-summary').textContent = `${r.via}: ${r.result.count} results for "${r.args.query}"`;
    clsResultsTable(r.result);
    $('#cls-detail').textContent = json(r);
  } catch (err) { $('#cls-query-summary').textContent = err.message; toast(err.message, true); }
});
$('#cls-upload-now').addEventListener('click', async () => {
  try {
    const r = await post('/api/cls/upload');
    $('#cls-output').textContent = json(r);
    toast(`Uploaded ${r.uploaded} events to CLS.`);
    await loadCls();
  } catch (err) { $('#cls-output').textContent = err.message; toast(err.message, true); }
});
$('#cls-ensure').addEventListener('click', async () => {
  try { $('#cls-output').textContent = json(await post('/api/cls/ensure')); toast('CLS topic/index ensured.'); }
  catch (err) { $('#cls-output').textContent = err.message; toast(err.message, true); }
});
$$('[data-cls-action]').forEach((btn) => btn.addEventListener('click', async () => {
  try {
    const r = await post(`/api/cls/stream/${btn.dataset.clsAction}`);
    $('#cls-output').textContent = r.output || json(r);
    toast(`Auto-stream ${btn.dataset.clsAction}: done`);
    await loadCls();
  } catch (err) { $('#cls-output').textContent = err.message; toast(err.message, true); }
}));

/* ---------- UI interaction measurements ---------- */
function uiEventsTable(items) {
  if (!items.length) { $('#ui-events-table').innerHTML = '<tbody><tr><td class="muted">No interactions recorded yet.</td></tr></tbody>'; return; }
  $('#ui-events-table').innerHTML = `<thead><tr><th>ID</th><th>Time</th><th>View</th><th>Action</th><th>Target</th><th>Status</th><th>ms</th></tr></thead><tbody>${
    items.map((r, i) => `<tr class="clickable" data-i="${i}"><td class="mono">${r.id}</td>
      <td class="mono">${esc(r.ts)}</td><td>${esc(r.view)}</td><td>${esc(r.action)}</td>
      <td class="mono">${esc(r.target)}</td>
      <td><span class="badge ${r.status === 'error' ? 'false' : 'online'}">${esc(r.status)}</span></td>
      <td class="mono">${r.duration_ms || '–'}</td></tr>`).join('')}</tbody>`;
  $$('#ui-events-table tr.clickable').forEach((tr) => tr.addEventListener('click', () => {
    $('#ui-detail').textContent = json(items[Number(tr.dataset.i)]);
  }));
}
function uiQueryResult(r, via) {
  const rows = r.results || (r.result && r.result.results) || [];
  const target = r.result || r;
  $('#ui-query-summary').textContent = `${via}: ${target.count} rows for "${target.query}"${(target.analysis || []).length ? ` · ${target.analysis.length} analysis rows` : ''}`;
  $('#ui-detail').textContent = json({query: target.query, from: target.from, to: target.to,
    count: target.count, analysis: target.analysis, sample: rows.slice(0, 5)});
}
async function loadUi() {
  try {
    const [stats, events, cls] = await Promise.all([
      api('/api/ui/stats'), api('/api/ui/events?limit=30'), api('/api/cls/status')]);
    const ui = cls.status.ui;
    $('#ui-kpis').innerHTML = [
      ['Interactions', stats.total, `${stats.sessions} sessions · local JSONL`, 'accent'],
      ['API calls', stats.api_calls, `avg ${stats.avg_duration_ms} ms · p95 ${stats.p95_duration_ms} ms`, ''],
      ['Errors', stats.by_status.error || 0, `error rate ${(stats.error_rate * 100).toFixed(1)}%`, 'amber'],
      ['In CLS', ui.uploaded, `${ui.pending} pending upload`, 'green'],
    ].map(([label, value, sub, k]) => `<div class="kpi ${k}"><div class="label">${label}</div><div class="value">${esc(value)}</div><div class="sub">${esc(sub)}</div></div>`).join('');
    const kv = (obj) => Object.entries(obj).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join('') || '<div class="k muted">no data</div>';
    $('#ui-by-action').innerHTML = kv(stats.by_action);
    $('#ui-by-view').innerHTML = kv(stats.by_view);
    $('#ui-store').innerHTML = kv({
      local_file: ui.path, local_records: ui.local, stream_cursor: ui.cursor,
      cls_uploaded: ui.uploaded, pending: ui.pending, last_upload: ui.last_upload || '–',
      cls_topic: cls.status.topic_id, first_event: stats.first_ts || '–', last_event: stats.last_ts || '–',
    });
    $('#ui-timeline').innerHTML = stats.timeline.length
      ? stats.timeline.map((b) => `<div class="chip"><b>${esc(b.minute)}</b><span>${b.count} interactions</span></div>`).join('')
      : '<p class="muted">No timeline buckets yet.</p>';
    uiEventsTable(events.items);
  } catch (err) { toast(err.message, true); }
}
$('#ui-refresh').addEventListener('click', loadUi);
$('#ui-query-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { uiQueryResult(await post('/api/ui/query', formObject(e.target)), 'CLS SearchLog'); }
  catch (err) { $('#ui-query-summary').textContent = err.message; toast(err.message, true); }
});
$('#ui-mcp-query').addEventListener('click', async () => {
  try {
    const r = await post('/api/ui/mcp/query', formObject($('#ui-query-form')));
    uiQueryResult(r, r.via);
  } catch (err) { $('#ui-query-summary').textContent = err.message; toast(err.message, true); }
});

/* ---------- log downloads (automation-friendly static links) ---------- */
async function loadExport() {
  try {
    const [contract, status, ui, cls] = await Promise.all([
      api('/api/export/manifest'), api('/api/status'), api('/api/ui/stats'), api('/api/cls/status')]);
    window.__EXPORT_CONTRACT__ = contract;
    $('#export-manifest').textContent = json(contract);
    $('#export-kpis').innerHTML = [
      ['Security events', status.totals.total, 'generated dataset', 'accent'],
      ['UI interactions', ui.total, `${ui.sessions} sessions`, ''],
      ['CLS interactions', cls.status.ui.uploaded, `${cls.status.ui.pending} pending`, 'green'],
      ['Download links', contract.links.length, 'stable ids · data-export', 'amber'],
    ].map(([label, value, sub, k]) => `<div class="kpi ${k}"><div class="label">${label}</div><div class="value">${esc(value)}</div><div class="sub">${esc(sub)}</div></div>`).join('');
    const kv = {
      base_url: contract.base_url, auth: contract.auth,
      nav_button: contract.ui.nav_button, view: contract.ui.view,
      topbar_button: contract.ui.topbar_button, link_selector: contract.ui.link_selector,
      contract_endpoint: contract.ui.contract_endpoint,
      endpoints: contract.endpoints.map((e) => e.path).join(' · '),
    };
    $('#export-contract').innerHTML = Object.entries(kv).map(([k, v]) => `<div class="k">${esc(k)}</div><div class="v">${esc(v)}</div>`).join('');
  } catch (err) { toast(err.message, true); }
}

/* ---------- tests, reports, servers, logs ---------- */
async function runTest(name, outputSelector) {
  const outputs = [outputSelector, '#test-console', '#quick-output'].filter((s, i, a) => s && a.indexOf(s) === i);
  outputs.forEach((s) => { if ($(s)) $(s).textContent = `Running ${name}...`; });
  try {
    const result = await post(`/api/test/${name}`);
    const text = `${result.command}\n\n${result.output}\n[exit ${result.exit_code}]`;
    outputs.forEach((s) => { if ($(s)) $(s).textContent = text; });
    toast(`${name}: ${result.exit_code === 0 ? 'passed' : 'failed'}`);
    await refreshStatus();
    await loadReports();
  } catch (err) {
    outputs.forEach((s) => { if ($(s)) $(s).textContent = err.message; });
    toast(err.message, true);
  }
}
$$('[data-test]').forEach((btn) => btn.addEventListener('click', () => runTest(btn.dataset.test)));

async function loadReports() {
  try {
    const data = await api('/api/reports');
    const entries = Object.entries(data.reports);
    $('#reports-grid').innerHTML = entries.length ? entries.map(([name, body]) =>
      `<div class="detail-card report-card"><h3>${esc(name)}</h3><div class="sub">${esc(data.folder)}</div><pre>${esc(json(body))}</pre></div>`).join('')
      : '<p class="muted">No reports yet. Run a test first.</p>';
  } catch (err) { toast(err.message, true); }
}
$('#reports-refresh').addEventListener('click', loadReports);

function renderServers() {
  $('#servers-table').innerHTML = `<thead><tr><th>Process</th><th>Connector</th><th>Transport</th><th>Port</th><th>PID</th><th>State</th><th>Log</th></tr></thead><tbody>${
    STATUS.servers.map((s) => `<tr><td class="mono">${esc(s.name)}</td><td>${esc(s.connector)}</td><td class="mono">${esc(s.transport)}</td>
      <td class="mono">${s.port}</td><td class="mono">${s.pid ?? '–'}</td>
      <td><span class="badge ${s.alive ? 'online' : 'offline'}">${s.alive ? 'running' : 'stopped'}</span></td>
      <td class="muted">${esc(s.log)}</td></tr>`).join('')
  }</tbody></table>`;
  const names = [...STATUS.servers.map((s) => s.name), 'web'];
  const current = $('#log-select').value;
  fillSelect('#log-select', names, names.includes(current) ? current : names[0]);
}
$$('[data-server]').forEach((btn) => btn.addEventListener('click', async () => {
  busy(btn, true);
  $('#server-output').textContent = `Running ${btn.dataset.server}...`;
  try {
    const result = await post(`/api/servers/${btn.dataset.server}`);
    $('#server-output').textContent = result.output + `\n[exit ${result.exit_code}]`;
    toast(`Servers ${btn.dataset.server} completed.`);
    await refreshStatus();
  } catch (err) { $('#server-output').textContent = err.message; toast(err.message, true); }
  busy(btn, false);
}));
async function tailLog() {
  const name = $('#log-select').value;
  if (!name) return;
  try {
    const data = await api(`/api/logs?name=${encodeURIComponent(name)}&lines=80`);
    $('#log-output').textContent = data.lines.join('\n') || '(empty log)';
  } catch (err) { $('#log-output').textContent = err.message; }
}
$('#log-refresh').addEventListener('click', tailLog);
$('#log-select').addEventListener('change', tailLog);

/* ---------- boot ---------- */
async function refreshStatus() {
  STATUS = await api('/api/status');
  renderDashboard();
  renderServers();
}
async function refreshAll(showToast = false) {
  try {
    CONFIG = await api('/api/config');
    renderSettingsForm();
    fillControls();
    renderConnectors();
    await refreshStatus();
    await loadReports();
    await loadCls();
    await loadUi();
    await loadExport();
    if (showToast) toast('Refreshed.');
  } catch (err) {
    $('#live-indicator').textContent = 'backend unreachable';
    toast(err.message, true);
  }
}
track('load', 'control-panel', {view: 'dashboard'});
refreshAll().then(() => { $('#event-filters').dispatchEvent(new Event('submit')); tailLog(); });
