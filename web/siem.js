/* SIEM Console — vanilla JS single page application, no external dependencies.
   All data is loaded with same-origin relative fetch() calls; authentication is
   handled by the browser (Basic credentials or the session cookie). */
(function () {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (v) => String(v === null || v === undefined ? '' : v)
    .replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const pretty = (v) => typeof v === 'string' ? v : JSON.stringify(v, null, 2);
  const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};
  const num = (v) => {
    if (typeof v === 'number') return Number.isFinite(v) ? v : 0;
    const n = Number(String(v === null || v === undefined ? '' : v).replace(/,/g, ''));
    return Number.isFinite(n) ? n : 0;
  };
  const fmtNum = (v) => {
    if (v === null || v === undefined || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'yes' : 'no';
    if (typeof v === 'number') return v.toLocaleString('en-US', { maximumFractionDigits: 2 });
    if (typeof v === 'object') return fmtNum(scalar(v));
    const s = String(v);
    const n = Number(s.replace(/,/g, ''));
    return s.trim() !== '' && Number.isFinite(n) && /^[-+]?[\d.,]+$/.test(s)
      ? n.toLocaleString('en-US', { maximumFractionDigits: 2 }) : s;
  };
  const scalar = (v) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      for (const k of ['value', 'count', 'total', 'score', 'avg', 'pct']) {
        if (v[k] !== undefined && typeof v[k] !== 'object') return v[k];
      }
      return Object.keys(v).length;
    }
    return v;
  };
  const items = (v, ...extra) => {
    if (Array.isArray(v)) return v;
    if (v && typeof v === 'object') {
      for (const k of ['items', 'data', 'results', 'rows', 'records', ...extra]) {
        if (Array.isArray(v[k])) return v[k];
      }
    }
    return [];
  };
  const pick = (o, keys) => {
    const d = obj(o);
    for (const k of keys) {
      const found = Object.keys(d).find((key) => key.toLowerCase() === k.toLowerCase());
      if (found !== undefined && d[found] !== undefined && d[found] !== null && d[found] !== '') return d[found];
    }
    return undefined;
  };
  const first = (o, keys) => pick(o, keys);
  const isErr = (v) => !!(v && v.__error);
  const empty = (msg) => `<div class="empty">${esc(msg)}</div>`;
  const errBox = (v, label) => `<div class="error">${esc(label)} unavailable: ${esc((v && v.__error) || 'unknown error')}</div>`;
  const badge = (v, extra = '') => `<span class="badge ${esc(String(v || '').toLowerCase())} ${extra}">${esc(v === null || v === undefined || v === '' ? 'n/a' : v)}</span>`;
  const inspectAttr = (v, title) => `data-inspect="${esc(JSON.stringify(v === undefined ? {} : v))}" data-title="${esc(title || 'Inspect')}"`;
  const state = {
    view: 'overview', loading: false, replayTimer: null, tail: null, tailRows: [],
    logTab: 'analytics', caseId: null, notebookDraft: null, focusOn: false,
    overview: null, logs: null, signals: null, rules: null, cases: null,
    incidents: null, monitors: null, threatintel: null, pipelines: null,
    audit: null, notebooks: null, integrations: null,
    radar: null, traceback: null, malware: null, killchain: null, preload: null,
    theme: 'default', scenario: null, kcTab: 'stages'
  };

  /* ---------- Scenario and theme helpers ---------- */
  function scenarioQuery(extra) {
    const p = new URLSearchParams();
    if (state.scenario) p.set('scenario', state.scenario);
    Object.keys(obj(extra)).forEach((k) => {
      const v = extra[k];
      if (v !== undefined && v !== null && v !== '') p.set(k, v);
    });
    const q = p.toString();
    return q ? '?' + q : '';
  }
  function setTheme(theme) {
    const t = String(theme || 'default');
    state.theme = t;
    document.body.dataset.theme = t;
    const chip = $('#theme-chip');
    if (chip) chip.innerHTML = `<span class="dot"></span> Theme: ${esc(t)}`;
  }
  function clearViewData() {
    Object.keys(VIEWS).forEach((k) => { state[k] = null; });
  }
  function updatePreloadStatus() {
    const host = $('#preload-status');
    if (!host) return;
    const d = obj(obj(state.preload).scenarios);
    const active = d.active !== undefined ? d.active : state.scenario;
    host.textContent = active
      ? `Active scenario: ${active} · Theme: ${d.active_theme || state.theme}`
      : `No active scenario · Theme: ${state.theme}`;
  }

  /* ---------- Small API helper ---------- */
  async function api(path, options = {}) {
    const init = {
      credentials: 'same-origin',
      ...options,
      headers: {
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {})
      }
    };
    const res = await fetch(path, init);
    const text = await res.text();
    let body = {};
    if (text) { try { body = JSON.parse(text); } catch (e) { body = text; } }
    if (!res.ok) {
      const detail = body && typeof body === 'object'
        ? (body.detail || body.error || body.message || res.statusText) : String(body || res.statusText);
      throw new Error(typeof detail === 'string' ? detail : `HTTP ${res.status}`);
    }
    return body;
  }
  const get = (p) => api(p);
  const post = (p, b) => api(p, { method: 'POST', body: JSON.stringify(b === undefined ? {} : b) });
  const patch = (p, b) => api(p, { method: 'PATCH', body: JSON.stringify(b === undefined ? {} : b) });
  const del = (p) => api(p, { method: 'DELETE' });
  async function safe(promise, label) {
    try { return await promise; } catch (e) {
      if (label) toast(`${label}: ${e.message}`, 'error');
      return { __error: e.message };
    }
  }
  async function save(path, method, body, message, view) {
    const result = await api(path, method === 'DELETE' ? { method } : { method, body: JSON.stringify(body || {}) });
    toast(message || 'Saved', 'success');
    await loadView(view || state.view);
    return result;
  }

  /* ---------- Toast, inspector, controls ---------- */
  function toast(message, kind = 'info') {
    const host = $('#toast');
    if (!host) return;
    const el = document.createElement('div');
    el.className = `toast-item ${kind}`;
    el.textContent = message;
    host.appendChild(el);
    setTimeout(() => { el.remove(); }, 5200);
  }
  function openInspector(title, value, scope) {
    $('#inspector-title').textContent = title || 'Inspector';
    $('#inspector-body').textContent = pretty(value);
    $('#inspector').classList.add('open');
    $('#inspector').setAttribute('aria-hidden', 'false');
    if (scope === 'signal' && value && typeof value === 'object') renderPlaybook(value);
  }
  function closeInspector() {
    $('#inspector').classList.remove('open');
    $('#inspector').setAttribute('aria-hidden', 'true');
  }
  function renderCurrent() { const cfg = VIEWS[state.view]; if (cfg && cfg.render) cfg.render(); }
  function replay() {
    document.body.classList.add('replay');
    renderCurrent();
    $('#live-indicator').hidden = true;
    $('#replay-indicator').hidden = false;
    clearTimeout(state.replayTimer);
    state.replayTimer = setTimeout(() => {
      document.body.classList.remove('replay');
      $('#live-indicator').hidden = false;
      $('#replay-indicator').hidden = true;
    }, 2600);
    toast('Charts replayed', 'success');
  }
  async function health() {
    try {
      const h = await get('/api/health');
      const ok = h.status === 'ok' || h.ok === true || h.healthy === true || h.status === 'healthy';
      $('#foot-health').textContent = ok ? 'OK' : String(h.status || 'degraded');
      const auth = h.auth || h.auth_mode || (h.web_auth && h.web_auth.enabled ? 'basic' : '');
      const label = auth ? `${String(auth).replace(/_/g, ' ')} · authenticated` : 'session / basic auth';
      $('#auth-status').innerHTML = `<span class="dot"></span> ${esc(label)}`;
      $('#foot-auth').textContent = auth ? String(auth) : 'browser session';
    } catch (e) {
      $('#foot-health').textContent = 'unreachable';
      $('#auth-status').innerHTML = '<span class="dot"></span> auth unknown';
      $('#foot-auth').textContent = 'unknown';
    }
  }

  /* ---------- Time and value helpers ---------- */
  function fmtTime(v) {
    if (v === null || v === undefined || v === '') return '—';
    let d;
    if (typeof v === 'number') d = new Date(v < 1e11 ? v * 1000 : v);
    else if (/^\d{10,13}$/.test(String(v))) d = new Date(Number(v) * (String(v).length === 10 ? 1000 : 1));
    else d = new Date(String(v));
    if (isNaN(d.getTime())) return String(v);
    return d.toLocaleString('en-US', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }
  function short(v, len = 220) {
    const s = typeof v === 'string' ? v : (typeof v === 'object' ? JSON.stringify(v) : String(v === undefined ? '' : v));
    return s.length > len ? `${s.slice(0, len - 1)}…` : s;
  }
  const SEV_COLORS = {
    critical: '#ff6b81', sev1: '#ff6b81', high: '#ffb454', sev2: '#ffb454',
    medium: '#5b93ff', sev3: '#5b93ff', low: '#38e8d0', sev4: '#38e8d0',
    info: '#a77bff', unknown: '#8ba3bd'
  };
  const colorFor = (k) => SEV_COLORS[String(k || '').toLowerCase()] || '#5b93ff';

  /* ---------- Chart builders (inline SVG / CSS only) ---------- */
  function normalizePairs(v) {
    const raw = items(v);
    if (raw.length) {
      return raw.map((x) => {
        if (x === null || typeof x !== 'object') return { label: String(x), value: 1, raw: x };
        return {
          label: String(first(x, ['label', 'name', 'key', 'rule', 'title', 'pattern', 'bucket', 'ts', 'tactic', 'technique', 'id']) || 'unknown'),
          value: num(scalar(first(x, ['value', 'count', 'total', 'hits', 'score', 'coverage', 'events', 'signals']))),
          raw: x
        };
      });
    }
    const d = obj(v);
    return Object.keys(d).filter((k) => !['items', 'data', 'results', 'rows', 'records'].includes(k))
      .map((k) => ({ label: k, value: num(scalar(d[k])), raw: { [k]: d[k] } }));
  }
  function svgBars(points, label = 'Value over time') {
    const p = (points || []).filter((x) => x && Number.isFinite(num(x.value)));
    if (!p.length) return empty('No time series data yet');
    const W = 720, H = 210, padL = 42, padR = 12, padT = 14, padB = 32;
    const max = Math.max(1, ...p.map((x) => num(x.value)));
    const step = (W - padL - padR) / p.length;
    const bw = Math.max(2, Math.min(step - 3, 36));
    const y = (v) => padT + (H - padT - padB) * (1 - num(v) / max);
    const grid = [0, .25, .5, .75, 1].map((f) => {
      const gy = padT + (H - padT - padB) * (1 - f);
      return `<line class="grid-line" x1="${padL}" y1="${gy.toFixed(1)}" x2="${W - padR}" y2="${gy.toFixed(1)}"/>` +
        `<text class="axis-label" x="4" y="${(gy + 3).toFixed(1)}">${esc(fmtNum(max * f))}</text>`;
    }).join('');
    const every = Math.max(1, Math.ceil(p.length / 8));
    const bars = p.map((x, i) => {
      const bx = padL + i * step + (step - bw) / 2;
      const by = y(x.value);
      return `<rect class="bar${i % 2 ? ' alt' : ''}" x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1, H - padB - by).toFixed(1)}" rx="2" style="animation-delay:${Math.min(i * 25, 700)}ms"><title>${esc(x.label)}: ${esc(fmtNum(x.value))}</title></rect>` +
        (i % every === 0 ? `<text class="axis-label" x="${(bx + bw / 2).toFixed(1)}" y="${H - 10}" text-anchor="middle">${esc(short(x.label, 10))}</text>` : '');
    }).join('');
    return `<svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}">
      <defs>
        <linearGradient id="barGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38e8d0"/><stop offset="100%" stop-color="#5b93ff" stop-opacity=".45"/></linearGradient>
        <linearGradient id="barGradAlt" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#a77bff"/><stop offset="100%" stop-color="#5b93ff" stop-opacity=".4"/></linearGradient>
      </defs>${grid}${bars}</svg>` +
      `<div class="legend"><span>Peak ${esc(fmtNum(max))}</span><span>${esc(p.length)} buckets</span><span><i style="background:linear-gradient(90deg,#38e8d0,#5b93ff)"></i>count</span></div>`;
  }
  function donutSvg(map) {
    const entries = Object.keys(obj(map)).map((k) => ({ label: k, value: num(scalar(map[k])) })).filter((x) => x.value > 0);
    const total = entries.reduce((a, x) => a + x.value, 0);
    if (!total) return empty('No severity data yet');
    const r = 58, c = 2 * Math.PI * r;
    let offset = 0;
    const rings = entries.map((x) => {
      const len = c * x.value / total;
      const seg = `<circle cx="80" cy="80" r="${r}" fill="none" stroke="${colorFor(x.label)}" stroke-width="19" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 80 80)"><title>${esc(x.label)}: ${esc(fmtNum(x.value))}</title></circle>`;
      offset += len;
      return seg;
    }).join('');
    const legend = entries.map((x) => `<div class="lg"><i style="background:${colorFor(x.label)}"></i>${esc(x.label)}<b>${esc(fmtNum(x.value))}</b></div>`).join('');
    return `<div class="donut-wrap"><svg viewBox="0 0 160 160" role="img" aria-label="Severity donut chart">
      <circle cx="80" cy="80" r="${r}" fill="none" stroke="#1b2945" stroke-width="19"/>${rings}
      <text x="80" y="76" text-anchor="middle" fill="#e8f2fb" font-family="ui-monospace,Menlo,monospace" font-size="22" font-weight="700">${esc(fmtNum(total))}</text>
      <text x="80" y="95" text-anchor="middle" fill="#8ba3bd" font-family="ui-monospace,Menlo,monospace" font-size="9">TOTAL</text>
      </svg><div class="donut-legend">${legend}</div></div>`;
  }
  function barRows(list, variant = '') {
    const rows = (list || []).filter(Boolean);
    if (!rows.length) return empty('No data for this selection');
    const max = Math.max(1, ...rows.map((x) => num(x.value)));
    return `<div class="bar-rows">${rows.map((x) => `<div class="bar-row" ${x.raw !== undefined ? inspectAttr(x.raw, String(x.label)) : ''}>
      <span class="lab" title="${esc(x.label)}">${esc(short(x.label, 60))}</span>
      <span class="track"><span class="fill ${variant}" style="--w:${(100 * num(x.value) / max).toFixed(1)}%"></span></span>
      <span class="val">${esc(fmtNum(x.value))}</span></div>`).join('')}</div>`;
  }
  function heatmapHtml(pairs) {
    const cells = (pairs || []).filter((x) => x && x.label);
    if (!cells.length) return empty('No MITRE coverage data yet');
    const max = Math.max(1, ...cells.map((x) => num(x.value)));
    return `<div class="hm">${cells.map((x) => {
      const f = num(x.value) / max;
      const a = (.08 + .42 * f).toFixed(2);
      return `<div class="hm-cell" style="background:linear-gradient(150deg,rgba(56,232,208,${a}),rgba(167,123,255,${(.05 + .22 * f).toFixed(2)}));border-color:rgba(56,232,208,${(.16 + .35 * f).toFixed(2)})" ${inspectAttr(x.raw, String(x.label))}>
        <span class="l" title="${esc(x.label)}">${esc(short(x.label, 22))}</span><span class="v" style="color:${f > .6 ? '#38e8d0' : '#cfe0ef'}">${esc(fmtNum(x.value))}</span></div>`;
    }).join('')}</div><div class="legend"><span><i style="background:rgba(56,232,208,.12)"></i>low coverage</span><span><i style="background:rgba(56,232,208,.5)"></i>high coverage</span></div>`;
  }
  function normalizeMitre(data) {
    const src = obj(data);
    const techList = (v) => (Array.isArray(v) ? v : Object.entries(obj(v)).map(([k, val]) => ({ id: k, count: val })))
      .map((x) => typeof x === 'string'
        ? { id: x, name: x, count: 1, raw: { technique: x } }
        : { id: first(x, ['id', 'technique', 'name', 'label', 'key']) || '', name: first(x, ['name', 'label', 'id', 'technique']) || '', count: num(scalar(first(x, ['count', 'value', 'coverage', 'rules', 'hits']))), raw: x });
    let tactics = [];
    if (Array.isArray(src.matrix)) {
      tactics = src.matrix.map((m) => ({ name: first(m, ['tactic', 'name', 'label']) || 'unknown', techniques: techList(first(m, ['techniques', 'items'])) }));
    } else if (Array.isArray(src.tactics)) {
      tactics = src.tactics.map((t) => typeof t === 'string'
        ? { name: t, techniques: [] }
        : { name: first(t, ['name', 'tactic', 'label', 'id']) || 'unknown', techniques: techList(first(t, ['techniques', 'items', 'values'])) });
    } else if (src.tactics && typeof src.tactics === 'object') {
      tactics = Object.entries(src.tactics).map(([k, v]) => ({ name: k, techniques: techList(v) }));
    }
    if (!tactics.length && src.techniques) {
      tactics = [{ name: 'ATT&CK techniques', techniques: techList(src.techniques) }];
    }
    if (!tactics.length) {
      tactics = normalizePairs(src).map((p) => ({ name: p.label, techniques: [{ id: p.label, name: p.label, count: p.value, raw: p.raw }] }));
    }
    return tactics;
  }
  function mitreFromRules(rules) {
    const map = {};
    rules.forEach((r) => {
      const t = first(r, ['mitre_tactic', 'tactic', 'attack_tactic']) || 'uncategorized';
      const tech = first(r, ['mitre_technique', 'technique', 'attack_technique']) || first(r, ['name', 'rule', 'title']) || 'rule';
      map[t] = map[t] || {};
      map[t][tech] = (map[t][tech] || 0) + 1;
    });
    return Object.entries(map).map(([name, techs]) => ({ name, techniques: techListFlat(techs) }));
    function techListFlat(t) { return Object.entries(t).map(([id, count]) => ({ id, name: id, count, raw: { tactic: name, technique: id, count } })); }
  }
  function mitreGridHtml(tactics) {
    const t = (tactics || []).filter((x) => x && x.name);
    if (!t.length) return empty('No ATT&CK coverage mapped yet');
    const max = Math.max(1, ...t.flatMap((x) => (x.techniques || []).map((z) => num(z.count))));
    return `<div class="mitre-grid">${t.map((x) => `<div class="mitre-col"><h4>${esc(short(x.name, 30))} · ${(x.techniques || []).length}</h4>
      ${(x.techniques || []).length ? x.techniques.map((z) => `<div class="mitre-cell${num(z.count) / max > .6 ? ' crit' : ''}" style="background:rgba(${num(z.count) / max > .6 ? '255,107,129' : '91,147,255'},${(.06 + .18 * num(z.count) / max).toFixed(2)})" ${inspectAttr(z.raw, `${x.name} / ${z.name}`)}>
        <span>${esc(short(z.name || z.id, 24))}</span><b>${esc(fmtNum(z.count))}</b></div>`).join('') : '<div class="hint">No techniques mapped</div>'}
      </div>`).join('')}</div><div class="legend"><span>Tactics × techniques density</span><span>Brighter cells indicate more rules</span></div>`;
  }
  function kvHtml(d) {
    const keys = Object.keys(obj(d));
    if (!keys.length) return empty('No coverage details yet');
    return `<div class="kv">${keys.map((k) => {
      const v = d[k];
      let shown;
      if (Array.isArray(v)) shown = `${v.length} entries`;
      else if (v && typeof v === 'object') shown = short(JSON.stringify(v), 90);
      else shown = fmtNum(v);
      return `<div class="kv-row"><span class="kv-key">${esc(k.replace(/_/g, ' '))}</span><span class="kv-val">${esc(shown)}</span></div>`;
    }).join('')}</div>`;
  }
  function listRows(list, build) {
    if (!list.length) return empty('Nothing to show yet');
    return `<div class="list-rows">${list.map(build).join('')}</div>`;
  }
  function timelineHtml(list) {
    if (!list.length) return empty('No timeline entries yet');
    return `<div class="timeline">${list.map((x) => {
      const d = obj(x);
      return `<div class="tl-item" ${inspectAttr(x, 'Timeline entry')}><div class="t">${esc(fmtTime(first(d, ['ts', 'timestamp', 'time', 'created_at', 'date'])))}</div>
        <div class="h">${esc(short(first(d, ['title', 'action', 'actor', 'name', 'text']) || 'Entry', 90))}</div>
        <div class="b">${esc(short(first(d, ['text', 'detail', 'description', 'note', 'status']) || '', 180))}</div></div>`;
    }).join('')}</div>`;
  }

  /* ---------- Investigation chart builders (inline SVG / CSS only) ---------- */
  const clamp01 = (v) => Math.min(1, Math.max(0, num(v)));
  const HEX = /^#(?:[0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
  function themeColor(v, fallback) {
    const s = String(v === null || v === undefined ? '' : v);
    return HEX.test(s) ? s : fallback;
  }
  function scenarioSwatchHtml(s, index) {
    const id = `swatch-${index}`;
    const a = themeColor(s.accent, '#5b93ff');
    const b = themeColor(s.accent2 || s.accent, '#a77bff');
    return `<span class="scenario-swatch" aria-hidden="true"><svg viewBox="0 0 46 32"><defs>
      <linearGradient id="${esc(id)}" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="${esc(a)}"/><stop offset="100%" stop-color="${esc(b)}"/></linearGradient>
      </defs><rect x="1" y="1" width="44" height="30" rx="6" fill="url(#${esc(id)})"/></svg></span>`;
  }
  function chipList(v, limit = 8, hot = false, blank = 'No techniques mapped') {
    const vals = items(v, 'techniques', 'tactics', 'indicators').map((x) => typeof x === 'string'
      ? x : String(first(x, ['id', 'technique', 'tactic', 'name', 'label', 'indicator', 'value']) || ''));
    if (!vals.length) return `<span class="hint">${esc(blank)}</span>`;
    return `<div class="behaviors">${vals.slice(0, limit).map((t) => `<span class="chip${hot ? ' hot' : ''}">${esc(short(t, 26))}</span>`).join('')}${vals.length > limit ? `<span class="chip">+${esc(vals.length - limit)}</span>` : ''}</div>`;
  }
  function radarSvg(nodes, edges) {
    const W = 720, H = 420, pad = 56;
    const list = (nodes || []).filter(Boolean).map(obj);
    const links = (edges || []).filter(Boolean).map(obj);
    if (!list.length) return empty('No correlation nodes for this scenario');
    const pos = (n) => ({ x: pad + clamp01(n.x) * (W - 2 * pad), y: pad + clamp01(n.y) * (H - 2 * pad) });
    const map = new Map(list.map((n) => [String(n.id), pos(n)]));
    const lines = links.map((e) => {
      const a = map.get(String(e.from)), b = map.get(String(e.to));
      if (!a || !b) return '';
      return `<line class="radar-edge" x1="${esc(a.x.toFixed(1))}" y1="${esc(a.y.toFixed(1))}" x2="${esc(b.x.toFixed(1))}" y2="${esc(b.y.toFixed(1))}" stroke-width="${esc((1 + Math.min(4, num(e.weight))).toFixed(1))}" ${inspectAttr(e, 'Correlation edge')}/>`;
    }).join('');
    const dots = list.map((n) => {
      const p = pos(n);
      const infected = !!n.infected;
      const r = (5 + Math.min(9, num(n.weight) * .6 + num(n.risk) * .12)).toFixed(1);
      return `<g class="radar-node${infected ? ' infected' : ''}" data-action="radar-node" data-id="${esc(n.id)}" ${inspectAttr(n, 'Correlation node')}>
        <circle class="radar-node-dot" cx="${esc(p.x.toFixed(1))}" cy="${esc(p.y.toFixed(1))}" r="${esc(r)}"/>
        <text class="radar-node-label" x="${esc((p.x + 12).toFixed(1))}" y="${esc((p.y + 3).toFixed(1))}">${esc(short(String(n.label || n.id || 'node'), 22))}</text>
        <title>${esc(`${n.label || n.id} · risk ${fmtNum(n.risk)}`)}</title></g>`;
    }).join('');
    return `<svg class="radar-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Correlation radar">${lines}${dots}</svg>
      <div class="legend"><span><i class="lg-node"></i>entity</span><span><i class="lg-node infected"></i>infected</span><span><i class="lg-edge"></i>correlation</span><span>${esc(list.length)} nodes · ${esc(links.length)} edges</span></div>`;
  }
  function architectureHtml(zones, assets, links) {
    const zs = (zones || []).filter(Boolean).map(obj);
    const as = (assets || []).filter(Boolean).map(obj);
    const ls = (links || []).filter(Boolean).map(obj);
    if (!zs.length && !as.length) return empty('No architecture data for this scenario');
    const groups = zs.length ? zs : [{ id: 'all', name: 'All zones', kind: 'zone' }];
    const cols = groups.map((z) => {
      const inZone = as.filter((a) => !zs.length || String(a.zone || '') === String(z.id) || String(a.zone || '') === String(z.name || ''));
      return `<div class="arch-zone"><h4 class="arch-zone-name">${esc(short(String(z.name || z.id), 40))} · ${esc(inZone.length)}</h4>
        <div class="arch-assets">${inZone.length ? inZone.map((a) => `<div class="arch-asset${a.infected ? ' infected' : ''}" data-action="traceback-asset" data-id="${esc(a.id)}" ${inspectAttr(a, 'Architecture asset')}>
          <span class="arch-asset-name">${esc(short(String(a.name || a.id), 28))}</span>
          <span class="arch-asset-meta">${esc(short(String(a.kind || 'asset'), 20))} · ${esc(fmtNum(a.confidence))}${a.infected ? ' · infected' : ''}</span>
        </div>`).join('') : '<div class="hint">No assets in this zone</div>'}</div></div>`;
    }).join('');
    const linkChips = ls.slice(0, 14).map((l) => `<span class="arch-link">${esc(short(String(l.from), 20))} → ${esc(short(String(l.to), 20))} <b>${esc(short(String(l.kind || 'link'), 16))}</b></span>`).join('');
    return `<div class="arch-zones">${cols}</div>${linkChips ? `<div class="arch-links">${linkChips}</div>` : ''}
      <div class="legend"><span>${esc(groups.length)} zones</span><span>${esc(as.length)} assets</span><span>${esc(ls.length)} links</span><span><i class="lg-node infected"></i>infected</span></div>`;
  }
  function killchainHtml(stages) {
    const list = (stages || []).filter(Boolean).map(obj);
    if (!list.length) return empty('No kill chain stages for this scenario');
    return `<div class="kc-flow">${list.map((s, i) => {
      const name = String(first(s, ['stage', 'phase', 'tactic', 'name']) || 'phase');
      const techs = first(s, ['techniques', 'tactics']) || [];
      return `<div class="kc-phase" ${inspectAttr(s, 'Kill chain phase')}>
        <div class="kc-phase-index">${esc(String(i + 1).padStart(2, '0'))}</div>
        <div class="kc-phase-name">${esc(short(name, 48))}</div>
        <div class="kc-phase-count">${esc(fmtNum(num(first(s, ['count', 'events', 'total']))))}</div>
        ${chipList(techs)}
        <div class="kc-phase-meta">${esc(items(first(s, ['evidence'])).length)} evidence items</div>
      </div>`;
    }).join('')}</div><div class="legend"><span>${esc(list.length)} phases</span><span>Technique chips show mapped ATT&amp;CK activity</span></div>`;
  }

  /* ---------- Query helpers ---------- */
  function logQueryParams(withRange = true) {
    const p = new URLSearchParams();
    const q = $('#log-query').value.trim();
    if (q) p.set('query', q);
    if (withRange) {
      p.set('limit', '100');
      const range = $('#log-range').value;
      if (range !== 'all') {
        const minutes = num(range) || 60;
        const now = Date.now();
        p.set('from', String(now - minutes * 60000));
        p.set('to', String(now));
      }
      const tier = $('#log-tier').value;
      if (tier && tier !== 'all') p.set('tier', tier);
    }
    return p.toString();
  }
  function analyticsQuery() {
    const p = new URLSearchParams();
    const q = $('#log-query').value.trim();
    if (q) p.set('query', q);
    p.set('group_by', $('#logs-group-by').value);
    p.set('measure', $('#logs-measure').value);
    return p.toString();
  }
  function auditQuery() {
    const p = new URLSearchParams();
    const actor = $('#audit-actor').value.trim(), action = $('#audit-action').value.trim();
    if (actor) p.set('actor', actor);
    if (action) p.set('action', action);
    return p.toString();
  }
  function epochMs(v) {
    const s = String(v === null || v === undefined ? '' : v).trim();
    if (!s) return undefined;
    if (/^\d{10,13}$/.test(s)) return Number(s) * (s.length === 10 ? 1000 : 1);
    const t = Date.parse(s);
    return Number.isFinite(t) ? t : undefined;
  }
  function setLogTab(name) {
    state.logTab = name;
    $$('.tab[data-tab]').forEach((t) => {
      const on = t.dataset.tab === name;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', String(on));
    });
    $$('.tab-pane').forEach((p) => p.classList.toggle('active', p.id === `logs-tab-${name}`));
  }

  /* ---------- Load functions (one per view) ---------- */
  async function loadOverview() {
    const [d, i] = await Promise.all([
      safe(get('/api/overview'), 'Overview'),
      safe(get('/api/integrations'), 'Integrations')
    ]);
    state.overview = { data: d, integrations: i };
  }
  async function loadLogs() {
    const [l, f, a, p] = await Promise.all([
      safe(get('/api/logs?' + logQueryParams()), 'Logs'),
      safe(get('/api/logs/facets'), 'Facets'),
      safe(get('/api/logs/analytics?' + analyticsQuery()), 'Analytics'),
      safe(get('/api/logs/patterns?' + new URLSearchParams({ query: $('#log-query').value.trim() })), 'Patterns')
    ]);
    state.logs = { logs: l, facets: f, analytics: a, patterns: p };
  }
  async function loadSignals() {
    const p = new URLSearchParams();
    const sev = $('#signals-severity').value, st = $('#signals-status').value;
    if (sev) p.set('severity', sev);
    if (st) p.set('status', st);
    const [s, stats] = await Promise.all([
      safe(get('/api/signals?' + p), 'Signals'),
      safe(get('/api/signals/stats'), 'Signal stats')
    ]);
    state.signals = { signals: s, stats };
  }
  async function loadRules() {
    const [r, m] = await Promise.all([
      safe(get('/api/rules'), 'Rules'),
      safe(get('/api/mitre'), 'MITRE coverage')
    ]);
    state.rules = { rules: r, mitre: m };
  }
  async function loadCases() {
    const [c, detail] = await Promise.all([
      safe(get('/api/cases'), 'Cases'),
      state.caseId ? safe(get('/api/cases/' + encodeURIComponent(state.caseId)), 'Case detail') : Promise.resolve(null)
    ]);
    state.cases = { cases: c, detail };
  }
  async function loadIncidents() { state.incidents = { incidents: await safe(get('/api/incidents'), 'Incidents') }; }
  async function loadMonitors() { state.monitors = { monitors: await safe(get('/api/monitors'), 'Monitors') }; }
  async function loadThreatintel() {
    const [i, e] = await Promise.all([
      safe(get('/api/iocs'), 'IOCs'),
      safe(get('/api/entities'), 'Entities')
    ]);
    state.threatintel = { iocs: i, entities: e };
  }
  async function loadPipelines() {
    const [p, s, f, a] = await Promise.all([
      safe(get('/api/pipelines'), 'Pipelines'),
      safe(get('/api/logs?limit=1&tier=standard'), 'Standard tier'),
      safe(get('/api/logs?limit=1&tier=flex'), 'Flex tier'),
      safe(get('/api/logs?limit=1&tier=archive'), 'Archive tier')
    ]);
    state.pipelines = { pipelines: p, tiers: { standard: s, flex: f, archive: a }, simOutput: state.pipelines && state.pipelines.simOutput };
  }
  async function loadAudit() { state.audit = { audit: await safe(get('/api/audit?' + auditQuery()), 'Audit trail') }; }
  async function loadNotebooks() { state.notebooks = { notebooks: await safe(get('/api/notebooks'), 'Notebooks') }; }
  async function loadIntegrations() {
    const [i, t, v, n, s] = await Promise.all([
      safe(get('/api/integrations'), 'Integrations'),
      safe(get('/api/mcp/tools'), 'MCP tools'),
      safe(get('/api/saved-views'), 'Saved views'),
      safe(get('/api/notifications'), 'Notifications'),
      safe(get('/api/suppressions'), 'Suppressions')
    ]);
    state.integrations = { integrations: i, tools: t, views: v, notifications: n, suppressions: s };
  }
  async function loadRadar() {
    const [r, a] = await Promise.all([
      safe(get('/api/correlation/radar' + scenarioQuery()), 'Correlation radar'),
      safe(get('/api/correlation/architecture' + scenarioQuery()), 'Architecture')
    ]);
    state.radar = { radar: r, architecture: a };
  }
  async function loadTraceback() {
    const asset = state.traceback && state.traceback.asset ? state.traceback.asset : '';
    const [t, a] = await Promise.all([
      safe(get('/api/correlation/traceback' + scenarioQuery(asset ? { asset } : {})), 'Traceback'),
      safe(get('/api/correlation/architecture' + scenarioQuery()), 'Architecture')
    ]);
    state.traceback = { traceback: t, architecture: a, asset };
  }
  async function loadMalware() {
    const [m] = await Promise.all([
      safe(get('/api/malware' + scenarioQuery()), 'Malware profiles')
    ]);
    state.malware = { malware: m };
  }
  async function loadKillchain() {
    const [k] = await Promise.all([
      safe(get('/api/killchain' + scenarioQuery()), 'Kill chain')
    ]);
    state.killchain = { killchain: k };
  }
  async function loadPreload() {
    const [s] = await Promise.all([
      safe(get('/api/scenarios'), 'Scenario packs')
    ]);
    state.preload = { scenarios: s };
  }

  /* ---------- View registry ---------- */
  const VIEWS = {
    overview: { title: 'Overview', subtitle: 'Security posture, detection coverage and ingestion health', load: loadOverview, render: () => renderOverview() },
    logs: { title: 'Log Explorer', subtitle: 'Search, facet, analyze and live-tail ingested events', load: loadLogs, render: () => renderLogs() },
    signals: { title: 'Signals Explorer', subtitle: 'Triage detections, assign owners and run playbooks', load: loadSignals, render: () => renderSignals() },
    rules: { title: 'Detection Rules', subtitle: 'Threshold, correlation and ATT&CK coverage', load: loadRules, render: () => renderRules() },
    cases: { title: 'Case Management', subtitle: 'Group signals, notes and incident escalation', load: loadCases, render: () => renderCases() },
    incidents: { title: 'Incident Management', subtitle: 'Declare incidents and track response status', load: loadIncidents, render: () => renderIncidents() },
    monitors: { title: 'Monitors', subtitle: 'Threshold alerting with downtime windows', load: loadMonitors, render: () => renderMonitors() },
    threatintel: { title: 'Threat Intelligence', subtitle: 'Indicators, enrichment and entity risk', load: loadThreatintel, render: () => renderThreatintel() },
    pipelines: { title: 'Ingest Pipelines', subtitle: 'Processors, simulation and retention lifecycle', load: loadPipelines, render: () => renderPipelines() },
    audit: { title: 'Audit Trail', subtitle: 'Every actor, action and resource change', load: loadAudit, render: () => renderAudit() },
    notebooks: { title: 'Notebooks', subtitle: 'Investigation notes and reusable analysis', load: loadNotebooks, render: () => renderNotebooks() },
    integrations: { title: 'Integrations', subtitle: 'Connected sources, MCP tools and saved views', load: loadIntegrations, render: () => renderIntegrations() },
    radar: { title: 'Correlation Radar', subtitle: 'Entity graph, zone architecture and correlation evidence', load: loadRadar, render: () => renderRadar() },
    traceback: { title: 'Traceback', subtitle: 'Reconstruct the attack path from entry point to root cause', load: loadTraceback, render: () => renderTraceback() },
    malware: { title: 'Malware Analysis', subtitle: 'Malware profiles, behaviors, indicators and attestation', load: loadMalware, render: () => renderMalware() },
    killchain: { title: 'Kill Chain', subtitle: 'ATT&CK stages, cyber kill chain phases and coverage', load: loadKillchain, render: () => renderKillchain() },
    preload: { title: 'Scenario Packs', subtitle: 'Load a prepared investigation and switch the console theme', load: loadPreload, render: () => renderPreload() }
  };

  async function loadView(name) {
    const cfg = VIEWS[name];
    if (!cfg) return;
    state.loading = true;
    $('#page-meta').textContent = 'Loading…';
    try { await cfg.load(); } catch (e) { toast(`${cfg.title} load failed: ${e.message}`, 'error'); }
    state.loading = false;
    try { cfg.render(); } catch (e) { toast(`${cfg.title} render failed: ${e.message}`, 'error'); }
    $('#page-meta').textContent = `Updated ${new Date().toLocaleTimeString('en-US', { hour12: false })}`;
  }
  async function activate(name) {
    if (!VIEWS[name]) name = 'overview';
    state.view = name;
    $$('.nav-item[data-view]').forEach((a) => {
      const on = a.dataset.view === name;
      a.classList.toggle('active', on);
      a.setAttribute('aria-current', on ? 'page' : 'false');
    });
    $$('.view').forEach((s) => s.classList.toggle('active', s.id === `view-${name}`));
    $('#page-title').textContent = VIEWS[name].title;
    $('#page-subtitle').textContent = VIEWS[name].subtitle;
    try { history.replaceState(null, '', '#' + name); } catch (e) { /* ignore */ }
    document.body.classList.remove('nav-open');
    $('#nav-toggle').setAttribute('aria-expanded', 'false');
    renderCurrent();
    await loadView(name);
  }

  /* ---------- 1. Overview ---------- */
  function renderOverview() {
    const d = obj(state.overview && state.overview.data);
    if (isErr(state.overview && state.overview.data)) {
      $('#overview-kpis').innerHTML = '';
      ['#overview-timeseries', '#overview-severity', '#overview-top-rules', '#overview-mitre'].forEach((s) => { $(s).innerHTML = errBox(state.overview.data, 'Overview'); });
    } else {
      const kpis = obj(d.kpis || d);
      const defs = [
        ['Logs ingested', ['logs_ingested', 'total_logs', 'logs', 'ingested', 'events'], 'Indexed events'],
        ['Signals', ['signals', 'total_signals', 'detections', 'alerts'], 'Detection signals'],
        ['Open cases', ['open_cases', 'cases_open', 'cases', 'open_investigations'], 'Active investigations'],
        ['MTTD', ['mttd', 'mttd_minutes', 'mean_time_to_detect', 'mean_time_to_detection'], 'Mean time to detect (min)'],
        ['MTTR', ['mttr', 'mttr_minutes', 'mean_time_to_resolve', 'mean_time_to_response'], 'Mean time to respond (min)'],
        ['False-positive rate', ['false_positive_rate', 'fp_rate', 'false_positives_rate'], 'Triage precision']
      ];
      $('#overview-kpis').innerHTML = defs.map(([label, keys, desc]) => {
        const v = scalar(first(kpis, keys));
        return `<div class="kpi"><div class="kpi-n">${esc(fmtNum(v))}</div><div class="kpi-l">${esc(label)}</div><div class="kpi-d">${esc(desc)}</div></div>`;
      }).join('');
      const ts = normalizePairs(d.timeseries);
      $('#overview-timeseries').innerHTML = svgBars(ts.map((p) => {
        const b = first(p.raw, ['bucket', 'ts', 'time', 'label']) || p.label;
        const timeLabel = (typeof b === 'number' || /^\d{10,13}$/.test(String(b))) ? fmtTime(b) : String(b);
        return { label: timeLabel, value: num(first(p.raw, ['count', 'value', 'total']) || p.value) };
      }), 'Log volume over time');
      $('#overview-timeseries-note').textContent = `${ts.length} buckets · peak ${fmtNum(Math.max(0, ...ts.map((p) => p.value)))}`;
      const severityMap = Object.fromEntries(normalizePairs(d.severity).map((p) => [p.label, p.value]));
      $('#overview-severity').innerHTML = donutSvg(severityMap);
      $('#overview-top-rules').innerHTML = barRows(normalizePairs(d.top_rules).slice(0, 8), 'v');
      const mitre = obj(d.mitre);
      const mitreCells = Array.isArray(mitre.matrix)
        ? mitre.matrix.map((m) => ({ label: String(first(m, ['tactic', 'name']) || 'tactic'), value: num(first(m, ['count', 'value'])), raw: m }))
        : normalizePairs(mitre.tactics || mitre.coverage || mitre.techniques || mitre);
      $('#overview-mitre').innerHTML = heatmapHtml(mitreCells);
    }
    $('#overview-coverage').innerHTML = kvHtml(obj(d.coverage));
    const integ = state.overview && state.overview.integrations;
    const sources = items(integ && (integ.sources || integ.integrations || integ.items), 'sources');
    if (isErr(integ)) $('#overview-integrations').innerHTML = errBox(integ, 'Integration health');
    else if (!sources.length) $('#overview-integrations').innerHTML = kvHtml(obj(integ));
    else $('#overview-integrations').innerHTML = listRows(sources, (s) => {
      const x = obj(s);
      return `<div class="list-row" ${inspectAttr(x, 'Integration')}><div><div class="t">${esc(first(x, ['name', 'id', 'source', 'type']) || 'source')}</div>
        <div class="m">${esc(short(first(x, ['status', 'state', 'detail', 'url']) || 'connected', 90))}</div></div>
        ${badge(first(x, ['status', 'state', 'health']) || 'connected')}</div>`;
    });
  }

  /* ---------- 2. Logs ---------- */
  function logRows() {
    const d = obj(state.logs);
    const base = items(d.logs);
    return (state.tail ? [...state.tailRows, ...base] : base).slice(0, 100);
  }
  function renderLogsTable() {
    const d = obj(state.logs);
    const rows = logRows();
    const total = d.logs && d.logs.total !== undefined ? d.logs.total : rows.length;
    $('#logs-total').textContent = `${fmtNum(total)} events`;
    let html;
    if (isErr(d.logs)) html = errBox(d.logs, 'Log search');
    else if (!rows.length) html = empty('No logs match this query. Try a wider time range or ingest a sample event.');
    else html = `<table class="data"><thead><tr><th>Time</th><th>Status</th><th>Service</th><th>Host</th><th>Message</th></tr></thead><tbody>${rows.map((l) => {
      const x = obj(l);
      return `<tr ${inspectAttr(x, 'Log event')}><td class="mono">${esc(fmtTime(first(x, ['timestamp', 'ts', '@timestamp', 'time', 'date', 'created_at'])))}</td>
        <td>${badge(first(x, ['status', 'level', 'severity']) || 'info')}</td>
        <td class="mono">${esc(short(first(x, ['service', 'source', 'component']) || '—', 40))}</td>
        <td class="mono">${esc(short(first(x, ['host', 'hostname', 'host_name']) || '—', 40))}</td>
        <td>${esc(short(first(x, ['message', 'msg', 'content', 'text', 'event']) || short(JSON.stringify(x), 200), 220))}</td></tr>`;
    }).join('')}</tbody></table>`;
    $('#logs-table').innerHTML = html;
    $('#log-export-btn').href = '/api/logs/export?' + logQueryParams(false);
    $('#log-tail-status').textContent = state.tail
      ? `Live Tail active · ${state.tailRows.length} streamed events` : '';
  }
  function facetChips(list, group, fieldName) {
    const vals = items(list);
    if (!vals.length) return `<div class="hint">No ${esc(group.toLowerCase())} available</div>`;
    return vals.slice(0, 18).map((v) => {
      const x = obj(v);
      const name = typeof v === 'string' ? v : (first(x, ['name', 'label', 'key', 'value', 'field']) || '');
      const count = typeof v === 'object' ? first(x, ['count', 'total', 'value', 'cardinality']) : '';
      const nested = typeof v === 'object' ? items(first(x, ['values', 'items', 'top_values'])) : [];
      return `<button class="facet-chip" type="button" data-action="facet" data-field="${esc(fieldName || name)}" data-value="${esc(nested.length ? '' : name)}"><span>${esc(short(name, 28))}</span><b>${count !== '' && count !== undefined ? esc(fmtNum(count)) : esc(nested.length || '')}</b></button>` +
        (nested.length ? `<div style="padding-left:8px">${nested.slice(0, 5).map((n) => {
          const nx = obj(n);
          const nv = typeof n === 'string' ? n : (first(nx, ['value', 'name', 'label']) || '');
          return `<button class="facet-chip" type="button" data-action="facet" data-field="${esc(name)}" data-value="${esc(nv)}"><span>${esc(short(nv, 24))}</span><b>${esc(fmtNum(first(nx, ['count', 'value']) || ''))}</b></button>`;
        }).join('')}</div>` : '');
    }).join('');
  }
  function renderFacets() {
    const f = state.logs && state.logs.facets;
    if (isErr(f)) { $('#logs-facets').innerHTML = errBox(f, 'Facets'); return; }
    const dims = items(obj(f).dimensions), measures = items(obj(f).measures);
    if (!dims.length && !measures.length) { $('#logs-facets').innerHTML = empty('No facets configured'); return; }
    $('#logs-facets').innerHTML =
      `<div class="facet-group"><div class="facet-head">Dimensions</div>${facetChips(dims, 'Dimensions')}</div>` +
      `<div class="facet-group"><div class="facet-head">Measures</div>${facetChips(measures, 'Measures')}</div>`;
    const fill = (sel, list, fallback) => {
      const cur = $(sel).value;
      const names = list.map((v) => typeof v === 'string' ? v : String(first(v, ['name', 'label', 'key', 'value', 'field']) || '')).filter(Boolean);
      const opts = [...new Set([...fallback, ...names])];
      $(sel).innerHTML = opts.map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join('');
      if (opts.includes(cur)) $(sel).value = cur;
    };
    fill('#logs-group-by', dims, ['service', 'host', 'status', 'source']);
    fill('#logs-measure', measures, ['count', 'unique', 'avg']);
  }
  function renderAnalyticsPane() {
    const a = state.logs && state.logs.analytics;
    $('#logs-analytics').innerHTML = isErr(a) ? errBox(a, 'Group-by analytics')
      : barRows(normalizePairs(a).slice(0, 20), 'v');
  }
  function renderPatternsPane() {
    const p = state.logs && state.logs.patterns;
    $('#logs-patterns').innerHTML = isErr(p) ? errBox(p, 'Patterns')
      : barRows(normalizePairs(p).slice(0, 20));
  }
  function renderLogs() {
    renderLogsTable();
    renderFacets();
    renderAnalyticsPane();
    renderPatternsPane();
    setLogTab(state.logTab);
  }
  function toggleTail() {
    const btn = $('#log-tail-btn');
    if (state.tail) {
      state.tail.close(); state.tail = null;
      btn.setAttribute('aria-pressed', 'false'); btn.classList.remove('on'); btn.textContent = '● Live Tail';
      toast('Live Tail stopped');
    } else {
      if (typeof EventSource === 'undefined') { toast('EventSource is unsupported in this browser', 'error'); return; }
      const es = new EventSource('/api/logs/tail');
      es.onmessage = (ev) => {
        let log; try { log = JSON.parse(ev.data); } catch (e) { log = { message: ev.data }; }
        state.tailRows.unshift(log);
        state.tailRows = state.tailRows.slice(0, 50);
        if (state.view === 'logs') renderLogsTable();
      };
      es.onerror = () => { toast('Live Tail stream interrupted', 'error'); };
      state.tail = es;
      btn.setAttribute('aria-pressed', 'true'); btn.classList.add('on'); btn.textContent = '■ Stop Tail';
      toast('Live Tail started', 'success');
      if (state.view !== 'logs') activate('logs');
    }
    renderLogsTable();
  }

  /* ---------- 3. Signals ---------- */
  function renderPlaybook(sig) {
    const p = first(sig, ['playbook', 'runbook', 'response_steps', 'steps']);
    let steps = [];
    if (Array.isArray(p)) steps = p.map((s) => typeof s === 'string' ? s : short(first(s, ['text', 'step', 'name', 'description']) || JSON.stringify(s), 200));
    else if (typeof p === 'string') steps = p.split(/\n+|;\s*|\d+\.\s*/).map((s) => s.trim()).filter(Boolean);
    else if (p && typeof p === 'object') steps = Object.values(p).map((s) => short(String(s), 200));
    $('#signals-playbook-title').textContent = short(String(first(sig, ['title', 'name', 'rule', 'rule_name']) || 'Signal'), 90);
    $('#signals-playbook').innerHTML = steps.length
      ? `<div class="playbook-steps">${steps.map((s) => `<div class="playbook-step">${esc(s)}</div>`).join('')}</div>` +
        `<div class="btn-row">${badge(first(sig, ['severity']) || 'info')} ${badge(first(sig, ['status']) || 'open', 'violet')} <span class="hint">${esc(short(first(sig, ['mitre_technique', 'technique']) || 'no ATT&CK tag', 60))}</span></div>`
      : empty('No playbook attached to this signal. Add response steps on the detection rule.');
  }
  function renderSignals() {
    const s = obj(state.signals);
    const sigs = items(s.signals);
    const stats = obj(s.stats);
    const total = first(stats, ['total', 'count', 'signals']);
    const open = first(stats, ['open', 'open_count']);
    $('#signals-stats').textContent = total !== undefined ? `${fmtNum(open === undefined ? total : open)} open · ${fmtNum(total)} total` : `${sigs.length} signals`;
    let html;
    if (isErr(s.signals)) html = errBox(s.signals, 'Signals');
    else if (!sigs.length) html = empty('No signals match these filters');
    else html = `<table class="data"><thead><tr><th></th><th>Time</th><th>Severity</th><th>Rule / Title</th><th>Status</th><th>Assignee</th><th>Actions</th></tr></thead><tbody>${sigs.map((v) => {
      const x = obj(v);
      const id = first(x, ['id', 'signal_id', 'uuid']) || '';
      const title = short(first(x, ['title', 'name', 'rule', 'rule_name', 'message']) || 'Signal', 70);
      return `<tr ${inspectAttr(x, 'Signal')} data-inspect-scope="signal">
        <td><input class="checkbox" type="checkbox" data-signal-check="${esc(id)}" aria-label="Select signal ${esc(id)}"></td>
        <td class="mono">${esc(fmtTime(first(x, ['timestamp', 'ts', 'created_at', 'time', 'date'])))}</td>
        <td>${badge(first(x, ['severity']) || 'info')}</td>
        <td><div class="cell-main">${esc(title)}</div><div class="cell-sub">${esc(short(first(x, ['mitre_technique', 'technique', 'rule_id']) || id, 50))}</div></td>
        <td>${badge(first(x, ['status']) || 'open')}</td>
        <td><div class="row-actions"><input class="input mono" data-assignee-for="${esc(id)}" value="${esc(first(x, ['assignee', 'owner']) || '')}" placeholder="owner" aria-label="Assignee"><button class="btn ghost sm" type="button" data-action="signal-assign" data-id="${esc(id)}">Set</button></div></td>
        <td><div class="row-actions">
          <button class="btn ghost sm" type="button" data-action="signal-status" data-id="${esc(id)}" data-status="open">Open</button>
          <button class="btn ghost sm" type="button" data-action="signal-status" data-id="${esc(id)}" data-status="under_review">Review</button>
          <button class="btn ghost sm" type="button" data-action="signal-status" data-id="${esc(id)}" data-status="archived">Archive</button>
          <button class="btn ghost sm" type="button" data-action="signal-playbook" data-id="${esc(id)}">Playbook</button>
        </div></td></tr>`;
    }).join('')}</tbody></table>`;
    $('#signals-table').innerHTML = html;
  }

  /* ---------- 4. Rules ---------- */
  function ruleFormPayload() {
    return {
      name: $('#rule-name').value.trim(),
      method: $('#rule-method').value,
      query: $('#rule-query').value.trim(),
      severity: $('#rule-severity').value,
      group_by: $('#rule-group-by').value.trim(),
      threshold: num($('#rule-threshold').value),
      window_s: num($('#rule-window').value),
      mitre_tactic: $('#rule-mitre-tactic').value.trim(),
      mitre_technique: $('#rule-mitre-technique').value.trim(),
      playbook: $('#rule-playbook').value.trim()
    };
  }
  function renderRules() {
    const r = obj(state.rules);
    const rules = items(r.rules);
    $('#rules-count').textContent = `${rules.length} rules`;
    let html;
    if (isErr(r.rules)) html = errBox(r.rules, 'Detection rules');
    else if (!rules.length) html = empty('No detection rules yet. Create one with the form.');
    else html = `<table class="data"><thead><tr><th>Rule</th><th>Method</th><th>MITRE</th><th>State</th><th>Actions</th></tr></thead><tbody>${rules.map((v) => {
      const x = obj(v);
      const id = first(x, ['id', 'rule_id', 'name']) || '';
      const enabled = x.enabled === undefined ? (x.status === 'enabled' || x.state === 'enabled') : !!x.enabled;
      const techs = [first(x, ['mitre_tactic', 'tactic']), first(x, ['mitre_technique', 'technique'])].filter(Boolean);
      return `<tr ${inspectAttr(x, 'Detection rule')}>
        <td><div class="cell-main">${esc(short(first(x, ['name', 'title', 'rule']) || id, 60))}</div><div class="cell-sub">${esc(short(first(x, ['query']) || '', 80))}</div></td>
        <td>${badge(first(x, ['method', 'type', 'detection_method']) || 'threshold', 'violet')}</td>
        <td><div class="mini-tags">${techs.length ? techs.map((t) => `<span class="tag">${esc(short(t, 26))}</span>`).join('') : '<span class="hint">—</span>'}</div></td>
        <td>${badge(enabled ? 'enabled' : 'disabled', enabled ? 'green' : 'muted')}</td>
        <td><div class="row-actions">
          <button class="btn ghost sm" type="button" data-action="rule-toggle" data-id="${esc(id)}" data-enabled="${enabled}">${enabled ? 'Disable' : 'Enable'}</button>
          <button class="btn ghost sm" type="button" data-action="rule-historical" data-id="${esc(id)}">Run historical job</button>
          <button class="btn ghost sm" type="button" data-action="rule-validate-row" data-id="${esc(id)}">Validate</button>
          <button class="btn ghost sm" type="button" data-action="rule-delete" data-id="${esc(id)}">Delete</button>
        </div></td></tr>`;
    }).join('')}</tbody></table>`;
    $('#rules-table').innerHTML = html;
    let tactics = isErr(r.mitre) ? [] : normalizeMitre(r.mitre);
    if (!tactics.length && rules.length) tactics = mitreFromRules(rules);
    $('#rules-mitre').innerHTML = isErr(r.mitre) && !rules.length ? errBox(r.mitre, 'MITRE coverage') : mitreGridHtml(tactics);
  }

  /* ---------- 5. Cases ---------- */
  function renderCases() {
    const c = obj(state.cases);
    const cases = items(c.cases);
    $('#cases-count').textContent = `${cases.length} cases`;
    $('#cases-table').innerHTML = isErr(c.cases) ? errBox(c.cases, 'Cases')
      : !cases.length ? empty('No cases yet. Create one to start an investigation.')
        : `<table class="data"><thead><tr><th>Case</th><th>Severity</th><th>Status</th><th>Assignee</th><th>Open</th></tr></thead><tbody>${cases.map((v) => {
          const x = obj(v);
          const id = first(x, ['id', 'case_id', 'uuid']) || '';
          return `<tr ${inspectAttr(x, 'Case')}>
            <td><div class="cell-main">${esc(short(first(x, ['title', 'name', 'subject']) || id, 70))}</div><div class="cell-sub">${esc(short(id, 40))}</div></td>
            <td>${badge(first(x, ['severity']) || 'medium')}</td><td>${badge(first(x, ['status', 'state']) || 'open')}</td>
            <td class="mono">${esc(short(first(x, ['assignee', 'owner']) || '—', 30))}</td>
            <td><button class="btn primary sm" type="button" data-action="case-open" data-id="${esc(id)}">Open</button></td></tr>`;
        }).join('')}</tbody></table>`;
    const rawDetail = c.detail && !isErr(c.detail) ? obj(c.detail) : null;
    const detail = rawDetail ? obj(rawDetail.case || rawDetail) : null;
    if (isErr(c.detail)) {
      $('#case-detail').innerHTML = errBox(c.detail, 'Case detail');
      $('#case-signals').innerHTML = ''; $('#case-notes').innerHTML = '';
      return;
    }
    if (!detail) {
      $('#case-detail-title').textContent = 'Select a case above';
      $('#case-detail').innerHTML = empty('Open a case to see its signals, timeline and notes.');
      $('#case-signals').innerHTML = ''; $('#case-notes').innerHTML = '';
      return;
    }
    $('#case-detail-title').textContent = short(String(first(detail, ['title', 'name']) || state.caseId || 'Case'), 90);
    $('#case-detail').innerHTML = kvHtml(obj(detail));
    const attached = items(first(rawDetail, ['signals', 'signal_ids', 'attached_signals', 'attachments']) || first(detail, ['signals', 'signal_ids', 'attached_signals', 'attachments']));
    $('#case-signals').innerHTML = attached.length ? listRows(attached, (s) => {
      const x = obj(s);
      const sid = typeof s === 'string' ? s : (first(x, ['id', 'signal_id', 'uuid']) || '');
      return `<div class="list-row" ${inspectAttr(x, 'Attached signal')}><div><div class="t">${esc(short(first(x, ['title', 'name', 'rule']) || sid, 70))}</div><div class="m">${esc(short(sid, 50))}</div></div>
        <button class="btn ghost sm" type="button" data-action="case-detach-signal" data-id="${esc(sid)}">Detach</button></div>`;
    }) : empty('No signals attached to this case');
    const notes = items(first(rawDetail, ['notes', 'timeline', 'events', 'activity']) || first(detail, ['notes', 'timeline', 'events', 'activity']));
    $('#case-notes').innerHTML = timelineHtml(notes);
  }

  /* ---------- 6. Incidents ---------- */
  function renderIncidents() {
    const i = obj(state.incidents);
    const list = items(i.incidents);
    $('#incidents-count').textContent = `${list.length} incidents`;
    $('#incidents-table').innerHTML = isErr(i.incidents) ? errBox(i.incidents, 'Incidents')
      : !list.length ? empty('No incidents declared')
        : `<table class="data"><thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Update</th></tr></thead><tbody>${list.map((v) => {
          const x = obj(v);
          const id = first(x, ['id', 'incident_id', 'uuid']) || '';
          const sev = first(x, ['severity']) || 'high';
          const st = first(x, ['status', 'state']) || 'declared';
          const statuses = [...new Set(['declared', 'open', 'investigating', 'mitigated', 'resolved', 'closed', String(st).toLowerCase()])];
          const severities = [...new Set(['critical', 'high', 'medium', 'low', 'sev1', 'sev2', 'sev3', 'sev4', String(sev).toLowerCase()])];
          return `<tr ${inspectAttr(x, 'Incident')}>
            <td><div class="cell-main">${esc(short(first(x, ['title', 'name', 'summary']) || id, 70))}</div><div class="cell-sub">${esc(fmtTime(first(x, ['created_at', 'timestamp', 'ts', 'date'])))}</div></td>
            <td>${badge(sev)}</td><td>${badge(st)}</td>
            <td><div class="row-actions">
              <select class="select" data-incident-status="${esc(id)}" aria-label="Incident status">${statuses.map((o) => `<option value="${esc(o)}"${o === String(st).toLowerCase() ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>
              <select class="select" data-incident-severity="${esc(id)}" aria-label="Incident severity">${severities.map((o) => `<option value="${esc(o)}"${o === String(sev).toLowerCase() ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>
              <button class="btn primary sm" type="button" data-action="incident-update" data-id="${esc(id)}">Update</button>
            </div></td></tr>`;
        }).join('')}</tbody></table>`;
    $('#incident-timeline').innerHTML = timelineHtml(list.slice(0, 12).map((v) => {
      const x = obj(v);
      return { ts: first(x, ['created_at', 'timestamp', 'ts', 'date']), title: first(x, ['title', 'name']) || 'Incident declared', text: `${first(x, ['severity']) || ''} · ${first(x, ['status', 'state']) || ''}` , raw: x };
    }));
  }

  /* ---------- 7. Monitors ---------- */
  function renderMonitors() {
    const m = obj(state.monitors);
    const list = items(m.monitors);
    $('#monitors-count').textContent = `${list.length} monitors`;
    $('#monitors-table').innerHTML = isErr(m.monitors) ? errBox(m.monitors, 'Monitors')
      : !list.length ? empty('No monitors configured')
        : `<table class="data"><thead><tr><th>Monitor</th><th>Query</th><th>Threshold / Window</th><th>Status</th><th>Actions</th></tr></thead><tbody>${list.map((v) => {
          const x = obj(v);
          const id = first(x, ['id', 'monitor_id', 'name']) || '';
          const enabled = x.enabled === undefined ? !['muted', 'disabled', 'downtime'].includes(String(first(x, ['status', 'state']) || '').toLowerCase()) : !!x.enabled;
          return `<tr ${inspectAttr(x, 'Monitor')}>
            <td><div class="cell-main">${esc(short(first(x, ['name', 'title']) || id, 60))}</div><div class="cell-sub">${esc(short(id, 40))}</div></td>
            <td class="mono">${esc(short(first(x, ['query']) || '—', 70))}</td>
            <td class="num">${esc(fmtNum(first(x, ['threshold']) || '—'))} / ${esc(fmtNum(first(x, ['window_s', 'window', 'window_seconds']) || '—'))}s</td>
            <td>${badge(first(x, ['status', 'state']) || (enabled ? 'enabled' : 'disabled'), enabled ? 'green' : 'muted')}</td>
            <td><div class="row-actions">
              <button class="btn ghost sm" type="button" data-action="monitor-toggle" data-id="${esc(id)}" data-enabled="${enabled}">${enabled ? 'Disable' : 'Enable'}</button>
              <button class="btn ghost sm" type="button" data-action="monitor-downtime" data-id="${esc(id)}">Downtime</button>
            </div></td></tr>`;
        }).join('')}</tbody></table>`;
  }

  /* ---------- 8. Threat Intel ---------- */
  function groupPairs(list, keyFn) {
    const map = {};
    list.forEach((v) => { const k = String(keyFn(obj(v)) || 'unknown'); map[k] = (map[k] || 0) + 1; });
    return Object.entries(map).sort((a, b) => b[1] - a[1]).map(([label, value]) => ({ label, value, raw: { [label]: value } }));
  }
  function renderThreatintel() {
    const t = obj(state.threatintel);
    const iocs = items(t.iocs);
    const entities = items(t.entities);
    $('#iocs-count').textContent = `${iocs.length} IOCs`;
    $('#iocs-table').innerHTML = isErr(t.iocs) ? errBox(t.iocs, 'IOCs')
      : !iocs.length ? empty('No indicators yet. Add one to enrich detections.')
        : `<table class="data"><thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Confidence / Intent</th><th>Actions</th></tr></thead><tbody>${iocs.map((v) => {
          const x = obj(v);
          const id = first(x, ['id', 'ioc_id', 'indicator']) || '';
          return `<tr ${inspectAttr(x, 'Indicator')}>
            <td class="mono"><span class="cell-main">${esc(short(first(x, ['indicator', 'value', 'ioc']) || id, 70))}</span></td>
            <td>${badge(first(x, ['type', 'ioc_type']) || 'ip', 'violet')}</td>
            <td class="mono">${esc(short(first(x, ['source', 'feed', 'provider']) || '—', 40))}</td>
            <td class="num">${esc(short(first(x, ['confidence', 'score', 'intention', 'category']) || '—', 30))}</td>
            <td><button class="btn ghost sm" type="button" data-action="ioc-delete" data-id="${esc(id)}">Delete</button></td></tr>`;
        }).join('')}</tbody></table>`;
    const stats = obj(obj(t.iocs).stats || obj(t.iocs).enrichment);
    $('#threatintel-stats').innerHTML = Object.keys(stats).length
      ? barRows(normalizePairs(stats), 'v') : barRows(groupPairs(iocs, (x) => first(x, ['type', 'ioc_type']) || 'ip'), 'v');
    $('#threatintel-map').innerHTML = barRows(groupPairs(iocs.concat(entities), (x) => first(x, ['country', 'geo', 'origin', 'source', 'region']) || 'unattributed').slice(0, 12), 'a');
    $('#entities-table').innerHTML = isErr(t.entities) ? errBox(t.entities, 'Entity risks')
      : !entities.length ? empty('No entity risk scores yet')
        : `<table class="data"><thead><tr><th>Entity</th><th>Type</th><th>Risk</th><th>Signals</th><th>Last seen</th></tr></thead><tbody>${entities.map((v) => {
          const x = obj(v);
          const risk = num(first(x, ['risk', 'risk_score', 'score']));
          return `<tr ${inspectAttr(x, 'Entity risk')}>
            <td class="mono"><span class="cell-main">${esc(short(first(x, ['name', 'entity', 'id', 'value']) || 'entity', 70))}</span></td>
            <td>${badge(first(x, ['type', 'entity_type']) || 'host', 'violet')}</td>
            <td class="num">${esc(fmtNum(risk))}</td><td class="num">${esc(fmtNum(first(x, ['signals', 'signal_count', 'count']) || 0))}</td>
            <td class="mono">${esc(fmtTime(first(x, ['last_seen', 'updated_at', 'timestamp', 'ts']) || first(obj(first(x, ['data'])), ['last_signal_at'])))}</td></tr>`;
        }).join('')}</tbody></table>`;
  }

  /* ---------- 9. Pipelines ---------- */
  function renderPipelines() {
    const p = obj(state.pipelines);
    const list = items(p.pipelines);
    $('#pipelines-count').textContent = `${list.length} pipelines`;
    $('#pipelines-table').innerHTML = isErr(p.pipelines) ? errBox(p.pipelines, 'Pipelines')
      : !list.length ? empty('No ingest pipelines configured')
        : `<table class="data"><thead><tr><th>Pipeline</th><th>Processors</th><th>State</th><th>Actions</th></tr></thead><tbody>${list.map((v) => {
          const x = obj(v);
          const id = first(x, ['id', 'pipeline_id', 'name']) || '';
          const procs = items(first(x, ['processors', 'steps', 'pipeline']));
          const enabled = x.enabled === undefined ? true : !!x.enabled;
          return `<tr ${inspectAttr(x, 'Pipeline')}>
            <td><div class="cell-main">${esc(short(first(x, ['name', 'title']) || id, 60))}</div><div class="cell-sub">${esc(short(id, 40))}</div></td>
            <td><div class="mini-tags">${procs.length ? procs.slice(0, 6).map((pr) => `<span class="tag">${esc(short(typeof pr === 'string' ? pr : first(pr, ['type', 'name', 'processor']) || 'step', 24))}</span>`).join('') : '<span class="hint">—</span>'}</div></td>
            <td>${badge(enabled ? 'enabled' : 'disabled', enabled ? 'green' : 'muted')}</td>
            <td><div class="row-actions">
              <button class="btn ghost sm" type="button" data-action="pipeline-edit" data-id="${esc(id)}">Edit</button>
              <button class="btn ghost sm" type="button" data-action="pipeline-simulate" data-id="${esc(id)}">Simulate</button>
            </div></td></tr>`;
        }).join('')}</tbody></table>`;
    const cur = $('#pipeline-simulate-id').value;
    $('#pipeline-simulate-id').innerHTML = list.length
      ? list.map((v) => { const x = obj(v); const id = first(x, ['id', 'pipeline_id', 'name']) || ''; return `<option value="${esc(id)}">${esc(short(first(x, ['name']) || id, 40))}</option>`; }).join('')
      : '<option value="">No pipelines</option>';
    if (list.some((v) => String(first(v, ['id', 'pipeline_id', 'name']) || '') === cur)) $('#pipeline-simulate-id').value = cur;
    const tiers = obj(p.tiers);
    const descriptions = { standard: 'Hot, indexed, full search', flex: 'Cost-optimized, slower queries', archive: 'Long-term, rehydrate on demand' };
    $('#tier-cards').innerHTML = Object.keys(descriptions).map((k) => {
      const v = tiers[k];
      const count = isErr(v) ? 'error' : fmtNum(v && v.total !== undefined ? v.total : items(v).length);
      return `<div class="tier-card"><div class="tier-name">${k}</div><div class="tier-count">${esc(count)}</div><div class="tier-desc">${esc(descriptions[k])}</div></div>`;
    }).join('');
    $('#pipeline-after').textContent = p.simOutput ? pretty(p.simOutput) : 'Simulation output appears here.';
  }

  /* ---------- 10. Audit ---------- */
  function renderAudit() {
    const a = obj(state.audit);
    const list = items(a.audit);
    $('#audit-export-btn').href = '/api/audit/export' + (auditQuery() ? '?' + auditQuery() : '');
    $('#audit-table').innerHTML = isErr(a.audit) ? errBox(a.audit, 'Audit trail')
      : !list.length ? empty('No audit entries match these filters')
        : `<table class="data"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Status</th><th>Notable</th></tr></thead><tbody>${list.map((v) => {
          const x = obj(v);
          const notable = first(x, ['notable', 'is_notable', 'flagged']);
          return `<tr ${inspectAttr(x, 'Audit entry')}>
            <td class="mono">${esc(fmtTime(first(x, ['timestamp', 'ts', 'time', 'created_at', 'date'])))}</td>
            <td class="mono">${esc(short(first(x, ['actor', 'user', 'username']) || '—', 40))}</td>
            <td>${badge(first(x, ['action', 'event']) || 'event', 'violet')}</td>
            <td class="mono">${esc(short(first(x, ['resource', 'target', 'object']) || '—', 60))}</td>
            <td>${badge(first(x, ['status', 'result']) || 'ok')}</td>
            <td>${notable === true || notable === 1 || String(notable).toLowerCase() === 'true' ? badge('notable', 'critical') : '<span class="hint">—</span>'}</td></tr>`;
        }).join('')}</tbody></table>`;
  }

  /* ---------- 11. Notebooks ---------- */
  function renderNotebooks() {
    const n = obj(state.notebooks);
    const list = items(n.notebooks);
    $('#notebooks-list').innerHTML = isErr(n.notebooks) ? errBox(n.notebooks, 'Notebooks')
      : listRows(list, (v) => {
        const x = obj(v);
        const id = first(x, ['id', 'notebook_id', 'title']) || '';
        return `<div class="list-row" data-action="notebook-open" data-id="${esc(id)}" ${inspectAttr(x, 'Notebook')}>
          <div><div class="t">${esc(short(first(x, ['title', 'name']) || id, 60))}</div><div class="m">${esc(fmtTime(first(x, ['updated_at', 'timestamp', 'created_at'])))}</div></div>${badge('open', 'violet')}</div>`;
      });
    const draft = state.notebookDraft;
    if (draft) {
      $('#notebook-id').value = draft.id || '';
      $('#notebook-title').value = draft.title || '';
      $('#notebook-content').value = draft.content || '';
      $('#notebook-editor-state').textContent = draft.id ? `Editing ${short(draft.title || draft.id, 40)}` : 'New notebook';
    }
  }

  /* ---------- 12. Integrations ---------- */
  function integrationSourcesHtml(i) {
    const d = obj(i);
    const sources = items(first(d, ['sources', 'integrations', 'connections', 'items']));
    const gmail = obj(d.gmail);
    const upstream = d.upstream;
    const wm = obj(first(d, ['workbuddy_mcp', 'workbuddy_mcp_servers']));
    const summary = `<div class="kv" style="margin-bottom:12px">
      <div class="kv-row"><span class="kv-key">upstream</span><span class="kv-val">${esc(short(upstream || 'http://127.0.0.1:49684/', 80))}</span></div>
      <div class="kv-row"><span class="kv-key">gmail</span><span class="kv-val">${esc(short(first(gmail, ['status', 'connected']) || 'unknown', 60))}</span></div>
      <div class="kv-row"><span class="kv-key">cached mcp servers</span><span class="kv-val">${esc(fmtNum(items(first(wm, ['servers'])).length))}</span></div>
    </div>`;
    if (sources.length) return summary + listRows(sources, (v) => {
      const x = obj(v);
      return `<div class="list-row" ${inspectAttr(x, 'Connected source')}><div><div class="t">${esc(short(first(x, ['name', 'id', 'source', 'type']) || 'source', 60))}</div>
        <div class="m">${esc(short(first(x, ['url', 'endpoint', 'detail', 'description']) || '', 90))}</div></div>${badge(first(x, ['status', 'state', 'health']) || 'connected')}</div>`;
    });
    if (!Object.keys(d).length) return empty('No connected sources reported');
    return summary + kvHtml(d);
  }
  function renderIntegrations() {
    const g = obj(state.integrations);
    const i = g.integrations;
    $('#integrations-sources').innerHTML = isErr(i) ? errBox(i, 'Integrations') : integrationSourcesHtml(i);
    const d = obj(i);
    const workbuddy = obj(first(d, ['workbuddy_mcp', 'workbuddy_mcp_servers', 'mcp_servers', 'cached_servers']));
    const servers = items(first(workbuddy, ['servers', 'mcp_servers']) || first(d, ['mcp_servers', 'workbuddy_mcp_servers', 'cached_servers', 'servers']));
    $('#integrations-mcp-servers').innerHTML = listRows(servers, (v) => {
      const x = obj(v);
      return `<div class="list-row" ${inspectAttr(x, 'Cached MCP server')}><div><div class="t">${esc(short(first(x, ['name', 'id', 'server']) || 'server', 60))}</div>
        <div class="m">${esc(short(first(x, ['command', 'transport', 'url', 'path']) || 'cached locally', 90))}</div></div>${badge(first(x, ['type', 'transport']) || 'cached', 'violet')}</div>`;
    });
    const tools = items(g.tools, 'tools');
    $('#mcp-tools-count').textContent = `${tools.length} tools`;
    $('#mcp-tools').innerHTML = isErr(g.tools) ? errBox(g.tools, 'MCP tools')
      : listRows(tools, (v) => {
        const x = obj(v);
        const name = first(x, ['name', 'tool', 'id']) || (typeof v === 'string' ? v : 'tool');
        return `<div class="list-row" ${inspectAttr(x, 'MCP tool')}><div><div class="t mono">${esc(short(name, 60))}</div>
          <div class="m">${esc(short(first(x, ['description', 'summary', 'server']) || 'SIEM MCP tool', 110))}</div></div>${badge(first(x, ['server', 'namespace', 'category']) || 'siem', 'violet')}</div>`;
      });
    const views = items(g.views);
    $('#saved-views').innerHTML = isErr(g.views) ? errBox(g.views, 'Saved views')
      : listRows(views, (v) => {
        const x = obj(v);
        const id = first(x, ['id', 'view_id', 'name']) || '';
        return `<div class="list-row" data-action="saved-view-open" data-id="${esc(id)}"><div><div class="t">${esc(short(first(x, ['name', 'title']) || id, 60))}</div>
          <div class="m mono">${esc(short(first(x, ['query', 'filter']) || '', 90))}</div></div>${badge(first(x, ['view', 'target']) || 'logs', 'violet')}</div>`;
      });
    const notices = items(g.notifications);
    $('#notifications-list').innerHTML = isErr(g.notifications) ? errBox(g.notifications, 'Notifications')
      : listRows(notices, (v) => {
        const x = obj(v);
        return `<div class="list-row" ${inspectAttr(x, 'Notification')}><div><div class="t">${esc(short(first(x, ['message', 'title', 'name', 'channel']) || 'notification', 70))}</div>
          <div class="m">${esc(fmtTime(first(x, ['timestamp', 'created_at', 'ts'])))}</div></div>${badge(first(x, ['status', 'channel']) || 'sent')}</div>`;
      });
    const sups = items(g.suppressions);
    $('#suppressions-list').innerHTML = isErr(g.suppressions) ? errBox(g.suppressions, 'Suppressions')
      : listRows(sups, (v) => {
        const x = obj(v);
        return `<div class="list-row" ${inspectAttr(x, 'Suppression')}><div><div class="t mono">${esc(short(first(x, ['query', 'name', 'rule']) || 'suppression', 70))}</div>
          <div class="m">${esc(short(first(x, ['reason', 'note']) || '', 90))}</div></div>${badge(first(x, ['status', 'state']) || 'active')}</div>`;
      });
  }

  /* ---------- 13. Correlation Radar ---------- */
  function kpiCards(defs) {
    return defs.map(([label, value, desc]) => `<div class="kpi"><div class="kpi-n">${esc(fmtNum(value))}</div><div class="kpi-l">${esc(label)}</div><div class="kpi-d">${esc(desc)}</div></div>`).join('');
  }
  function renderRadar() {
    const r = obj(state.radar);
    const d = obj(r.radar);
    const a = obj(r.architecture);
    const nodes = items(d.nodes, 'nodes');
    const edges = items(d.edges, 'edges');
    const stats = obj(d.stats);
    const zones = items(a.zones, 'zones');
    const assets = items(a.assets, 'assets');
    const links = items(a.links, 'links');
    $('#radar-kpis').innerHTML = kpiCards([
      ['Correlated nodes', stats.nodes !== undefined ? stats.nodes : nodes.length, 'Entities in the graph'],
      ['Correlation edges', stats.edges !== undefined ? stats.edges : edges.length, 'Relationships with evidence'],
      ['Infected nodes', stats.infected !== undefined ? stats.infected : nodes.filter((n) => obj(n).infected).length, 'Compromised entities'],
      ['Peak risk', stats.max_risk !== undefined ? stats.max_risk : Math.max(0, ...nodes.map((n) => num(obj(n).risk))), 'Highest risk score']
    ]);
    $('#radar-note').textContent = `Scenario: ${d.scenario || state.scenario || 'active'} · ${nodes.length} nodes · ${edges.length} edges`;
    $('#radar-architecture-note').textContent = `${zones.length} zones · ${assets.length} assets · ${links.length} links`;
    $('#radar-graph').innerHTML = isErr(r.radar) ? errBox(r.radar, 'Correlation radar')
      : !nodes.length ? empty('No correlated entities for this scenario') : radarSvg(nodes, edges);
    $('#radar-architecture').innerHTML = isErr(r.architecture) ? errBox(r.architecture, 'Architecture')
      : !zones.length && !assets.length ? empty('No architecture data for this scenario') : architectureHtml(zones, assets, links);
    $('#radar-nodes-count').textContent = `${nodes.length} nodes · ${edges.length} edges`;
    $('#radar-nodes').innerHTML = isErr(r.radar) ? errBox(r.radar, 'Correlation radar')
      : !nodes.length ? empty('No entities to inspect yet')
        : `<table class="data"><thead><tr><th>Entity</th><th>Kind</th><th>Weight</th><th>Risk</th><th>State</th><th>Inspect</th></tr></thead><tbody>${nodes.map((v) => {
          const x = obj(v);
          const infected = !!x.infected;
          return `<tr ${inspectAttr(x, 'Correlation node')}>
            <td><div class="cell-main">${esc(short(String(x.label || x.id || 'node'), 60))}</div><div class="cell-sub">${esc(short(String(x.id || ''), 50))}</div></td>
            <td>${badge(x.kind || 'entity', 'violet')}</td>
            <td class="num">${esc(fmtNum(x.weight))}</td>
            <td class="num">${esc(fmtNum(x.risk))}</td>
            <td>${badge(infected ? 'infected' : 'clean', infected ? 'critical' : 'green')}</td>
            <td><button class="btn ghost sm" type="button" data-action="radar-node" data-id="${esc(x.id)}">Inspect</button></td></tr>`;
        }).join('')}</tbody></table>`;
    const edgePairs = edges.map((e) => {
      const x = obj(e);
      return { label: `${String(x.from || '')} → ${String(x.to || '')}`, value: num(x.weight), raw: x };
    }).sort((p, q) => q.value - p.value);
    $('#radar-edges').innerHTML = isErr(r.radar) ? errBox(r.radar, 'Correlation radar')
      : !edges.length ? empty('No correlation evidence for this scenario')
        : barRows(edgePairs.slice(0, 12), 'v') + kvHtml(stats);
  }

  /* ---------- 14. Traceback ---------- */
  function renderTraceback() {
    const t = obj(state.traceback);
    const d = obj(t.traceback);
    const a = obj(t.architecture);
    const steps = items(d.steps, 'steps');
    const infected = items(d.infected, 'infected');
    const path = items(d.path, 'path');
    const archAssets = items(a.assets, 'assets');
    const zones = items(a.zones, 'zones');
    const links = items(a.links, 'links');
    $('#traceback-kpis').innerHTML = kpiCards([
      ['Traceback steps', steps.length, 'Reconstructed events'],
      ['Path length', path.length, 'Assets in the attack path'],
      ['Impacted assets', num(d.impacted_count) || infected.length, 'Assets affected by the intrusion'],
      ['Selected asset', d.asset || t.asset || 'all', 'Current traceback scope']
    ]);
    $('#traceback-note').textContent = `Scenario: ${d.scenario || state.scenario || 'active'} · ${steps.length} steps · ${path.length} hops`;
    $('#traceback-architecture-note').textContent = `${zones.length} zones · ${archAssets.length} assets · ${links.length} links`;
    $('#traceback-architecture').innerHTML = isErr(t.architecture) ? errBox(t.architecture, 'Architecture')
      : !zones.length && !archAssets.length ? empty('No architecture data for this scenario') : architectureHtml(zones, archAssets, links);
    const select = $('#traceback-asset-select');
    const chosen = String(d.asset || t.asset || '');
    const candidates = [...new Set([...infected, ...archAssets].map((v) => String(first(v, ['id', 'asset', 'name']) || '')).filter(Boolean))];
    select.innerHTML = `<option value="">All assets</option>${candidates.map((id) => `<option value="${esc(id)}"${id === chosen ? ' selected' : ''}>${esc(short(id, 60))}</option>`).join('')}`;
    select.value = candidates.includes(chosen) ? chosen : '';
    $('#traceback-path').innerHTML = isErr(t.traceback) ? errBox(t.traceback, 'Traceback')
      : kvHtml({
        'entry point': d.entry_point || 'unknown',
        'root cause': d.root_cause || 'unknown',
        asset: chosen || 'all',
        'impacted count': fmtNum(num(d.impacted_count) || infected.length),
        path: path.length ? path.map((p) => String(p)).join(' → ') : 'no path reported'
      });
    $('#traceback-timeline').innerHTML = isErr(t.traceback) ? errBox(t.traceback, 'Traceback')
      : !steps.length ? empty('No traceback steps for this asset')
        : timelineHtml(steps.map((s) => {
          const x = obj(s);
          return {
            ts: x.ts,
            title: `${String(x.technique || x.tactic || 'step')} · ${String(x.asset || '')}`,
            text: String(x.message || x.action || ''),
            raw: x
          };
        }));
    $('#traceback-steps').innerHTML = isErr(t.traceback) ? errBox(t.traceback, 'Traceback')
      : !steps.length ? empty('No traceback steps for this asset')
        : `<table class="data"><thead><tr><th>Step</th><th>Asset</th><th>Technique / Tactic</th><th>Action</th><th>Confidence</th></tr></thead><tbody>${steps.map((s) => {
          const x = obj(s);
          return `<tr ${inspectAttr(x, 'Traceback step')}>
            <td class="num">${esc(fmtNum(x.step))}</td>
            <td class="mono">${esc(short(String(x.asset || '—'), 40))}</td>
            <td><div class="cell-main">${esc(short(String(x.technique || '—'), 30))}</div><div class="cell-sub">${esc(short(String(x.tactic || ''), 40))}</div></td>
            <td>${esc(short(String(x.action || x.message || '—'), 80))}</td>
            <td class="num">${esc(fmtNum(x.confidence))}</td></tr>`;
        }).join('')}</tbody></table>`;
    $('#traceback-infected').innerHTML = isErr(t.traceback) ? errBox(t.traceback, 'Traceback')
      : !infected.length ? empty('No impacted assets reported')
        : `<table class="data"><thead><tr><th>Asset</th><th>Zone</th><th>Kind</th><th>Confidence</th><th>First event</th><th>Trace</th></tr></thead><tbody>${infected.map((v) => {
          const x = typeof v === 'string' ? { id: v, name: v } : obj(v);
          return `<tr ${inspectAttr(x, 'Impacted asset')}>
            <td><div class="cell-main">${esc(short(String(x.name || x.id || 'asset'), 60))}</div><div class="cell-sub">${esc(short(String(x.id || ''), 50))}</div></td>
            <td class="mono">${esc(short(String(x.zone || '—'), 30))}</td>
            <td>${badge(x.kind || 'asset', 'violet')}</td>
            <td class="num">${esc(fmtNum(x.confidence))}</td>
            <td><div class="mono">${esc(short(String(x.first_uid || '—'), 30))}</div><div class="cell-sub">${esc(short(String(x.technique || ''), 30))}</div></td>
            <td><button class="btn ghost sm" type="button" data-action="traceback-asset" data-id="${esc(x.id)}">Trace</button></td></tr>`;
        }).join('')}</tbody></table>`;
  }

  /* ---------- 15. Malware Analysis ---------- */
  function renderMalware() {
    const m = obj(state.malware);
    const d = obj(m.malware);
    const profiles = items(d.profiles, 'profiles');
    const families = [...new Set(profiles.map((p) => String(obj(p).family || 'unknown')))];
    const techniqueCount = profiles.reduce((n, p) => n + items(obj(p).techniques, 'techniques').length, 0);
    $('#malware-count').textContent = `${profiles.length} profiles`;
    $('#malware-kpis').innerHTML = kpiCards([
      ['Profiles', num(d.count) || profiles.length, 'Malware samples analyzed'],
      ['Families', families.length, 'Distinct malware families'],
      ['Techniques', techniqueCount, 'Mapped ATT&CK techniques'],
      ['Indicators', profiles.reduce((n, p) => n + items(obj(p).indicators, 'indicators').length, 0), 'Collected indicators']
    ]);
    $('#malware-profiles').innerHTML = isErr(m.malware) ? errBox(m.malware, 'Malware profiles')
      : !profiles.length ? empty('No malware profiles for this scenario')
        : `<table class="data"><thead><tr><th>Sample</th><th>Family</th><th>SHA-256</th><th>Assets</th><th>Severity</th><th>Inspect</th></tr></thead><tbody>${profiles.map((v) => {
          const x = obj(v);
          return `<tr ${inspectAttr(x, 'Malware profile')}>
            <td><div class="cell-main">${esc(short(String(x.name || 'sample'), 60))}</div><div class="cell-sub">${esc(items(x.assets, 'assets').length)} affected assets</div></td>
            <td>${badge(x.family || 'unknown', 'violet')}</td>
            <td class="mono">${esc(short(String(x.sha256 || '—'), 40))}</td>
            <td class="num">${esc(items(x.assets, 'assets').length)}</td>
            <td>${badge(x.severity || 'high')}</td>
            <td><button class="btn ghost sm" type="button" data-action="malware-profile" data-id="${esc(x.name)}">Inspect</button></td></tr>`;
        }).join('')}</tbody></table>`;
    const behaviorPairs = {};
    profiles.forEach((p) => items(obj(p).behaviors, 'behaviors').forEach((b) => {
      const label = String(typeof b === 'string' ? b : (first(b, ['name', 'behavior', 'label', 'id']) || 'behavior'));
      behaviorPairs[label] = (behaviorPairs[label] || 0) + 1;
    }));
    $('#malware-behaviors').innerHTML = isErr(m.malware) ? errBox(m.malware, 'Malware profiles')
      : barRows(normalizePairs(behaviorPairs).slice(0, 14), 'a');
    $('#malware-indicators').innerHTML = isErr(m.malware) ? errBox(m.malware, 'Malware profiles')
      : !profiles.length ? empty('No indicators for this scenario')
        : listRows(profiles, (v) => {
          const x = obj(v);
          return `<div class="list-row" ${inspectAttr(x, 'Malware profile')}><div>
            <div class="t">${esc(short(String(x.name || 'sample'), 60))}</div>
            <div class="m mono">${esc(short(String(x.sha256 || '—'), 64))}</div>
            ${chipList(x.indicators, 10, true, 'No indicators reported')}
            ${chipList(x.techniques, 8, false, 'No techniques mapped')}
            <div class="m">${esc(short(String(x.attestation || d.note || ''), 180))}</div></div>
            ${badge(x.severity || 'high')}</div>`;
        });
  }

  /* ---------- 16. Kill Chain ---------- */
  function setKcTab(name) {
    const tab = name === 'phases' ? 'phases' : 'stages';
    state.kcTab = tab;
    $$('.tab[data-kc-tab]').forEach((b) => {
      const on = b.dataset.kcTab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    });
    $$('.kc-pane').forEach((p) => p.classList.toggle('active', p.id === `kc-pane-${tab}`));
  }
  function killchainTactics(stages, tactics, counts) {
    const stageList = stages.map(obj);
    const names = (tactics.length ? tactics : stageList.map((s) => first(s, ['tactic', 'stage', 'phase']) || ''))
      .map((t) => String(typeof t === 'string' ? t : (first(t, ['name', 'tactic', 'id', 'stage']) || '')))
      .filter(Boolean);
    return [...new Set(names)].map((name) => {
      const matched = stageList.filter((s) => String(first(s, ['tactic', 'stage', 'phase']) || '') === name);
      const techs = matched.flatMap((s) => items(first(s, ['techniques']), 'techniques'));
      const cells = (techs.length ? techs : Object.keys(counts)).map((t) => {
        const tid = String(typeof t === 'string' ? t : (first(t, ['id', 'technique', 'name']) || ''));
        const count = num(counts[tid] !== undefined ? counts[tid] : (typeof t === 'object' ? first(t, ['count']) : 1));
        return { id: tid, name: tid, count, raw: { tactic: name, technique: tid, count } };
      }).filter((z) => z.id);
      return { name, techniques: cells };
    });
  }
  function renderKillchain() {
    const k = obj(state.killchain);
    const d = obj(k.killchain);
    const stages = items(d.stages, 'stages');
    const phases = items(d.cyber_kill_chain, 'cyber_kill_chain');
    const tactics = items(d.tactics, 'tactics');
    const techniques = items(d.techniques, 'techniques');
    const coverage = obj(d.coverage);
    const counts = obj(d.technique_counts);
    $('#killchain-kpis').innerHTML = kpiCards([
      ['ATT&CK stages', stages.length, 'Mapped attack stages'],
      ['Tactics', tactics.length, 'Distinct tactics observed'],
      ['Techniques', techniques.length || Object.keys(counts).length, 'Distinct techniques observed'],
      ['Coverage', coverage.mapped !== undefined && coverage.total ? `${fmtNum(coverage.mapped)} / ${fmtNum(coverage.total)}` : '—', 'Mapped over total events']
    ]);
    $('#killchain-note').textContent = `Scenario: ${d.scenario || state.scenario || 'active'} · ${stages.length} stages · ${phases.length} kill chain phases`;
    $('#killchain-stages').innerHTML = isErr(k.killchain) ? errBox(k.killchain, 'Kill chain')
      : !stages.length ? empty('No ATT&CK stages for this scenario') : killchainHtml(stages);
    $('#killchain-phases').innerHTML = isErr(k.killchain) ? errBox(k.killchain, 'Kill chain')
      : !phases.length ? empty('No cyber kill chain phases for this scenario') : killchainHtml(phases);
    $('#killchain-coverage').innerHTML = isErr(k.killchain) ? errBox(k.killchain, 'Kill chain')
      : kvHtml({ ...coverage, tactics: tactics.length, techniques: techniques.length, stages: stages.length });
    $('#killchain-techniques').innerHTML = isErr(k.killchain) ? errBox(k.killchain, 'Kill chain')
      : mitreGridHtml(killchainTactics(stages, tactics, counts));
    const evidence = stages.flatMap((s) => {
      const x = obj(s);
      const stage = String(first(x, ['stage', 'tactic', 'phase']) || '');
      return items(first(x, ['evidence']), 'evidence').map((e) => {
        const uid = typeof e === 'string' ? e : String(first(e, ['uid', 'id', 'event']) || '');
        return { stage, uid, raw: { stage, uid, evidence: e } };
      });
    });
    $('#killchain-evidence').innerHTML = isErr(k.killchain) ? errBox(k.killchain, 'Kill chain')
      : !evidence.length ? empty('No stage evidence for this scenario')
        : `<table class="data"><thead><tr><th>Stage</th><th>Tactic</th><th>Evidence</th><th>Count</th></tr></thead><tbody>${evidence.slice(0, 60).map((e) => {
          return `<tr ${inspectAttr(e.raw, 'Stage evidence')}>
            <td class="mono">${esc(short(e.stage, 50))}</td>
            <td>${esc(short(String(first(obj(stages.find((s) => String(first(s, ['stage']) || '') === e.stage)), ['tactic']) || '—'), 50))}</td>
            <td class="mono">${esc(short(e.uid, 60))}</td>
            <td class="num">${esc(fmtNum(first(obj(stages.find((s) => String(first(s, ['stage']) || '') === e.stage)), ['count']) || 0))}</td></tr>`;
        }).join('')}</tbody></table>`;
    setKcTab(state.kcTab);
  }

  /* ---------- 17. Scenario Packs ---------- */
  function renderPreload() {
    const p = obj(state.preload);
    const d = obj(p.scenarios);
    const list = items(d.scenarios, 'scenarios');
    updatePreloadStatus();
    $('#preload-cards').innerHTML = isErr(p.scenarios) ? errBox(p.scenarios, 'Scenario packs')
      : !list.length ? empty('No scenario packs available')
        : `<div class="scenario-grid">${list.map((v, i) => {
          const s = obj(v);
          const id = String(s.id || '');
          const active = String(d.active || '') === id;
          const counts = [
            ['Events', s.event_count], ['Stages', s.stage_count], ['Assets', s.asset_count],
            ['Malware', s.malware_count], ['Impacted', s.impacted_count]
          ];
          return `<div class="scenario-card${active ? ' active' : ''}">
            <div class="scenario-head">${scenarioSwatchHtml(s, i)}
              <div><div class="scenario-name">${esc(short(String(s.name || id), 50))}</div>
                <div class="scenario-type">${esc(short(String(s.case_type || 'case'), 40))} · ${esc(short(String(s.theme || 'default'), 20))}</div></div>
              ${active ? badge('active', 'green') : ''}
            </div>
            <p class="scenario-summary">${esc(short(String(s.summary || 'No summary available'), 240))}</p>
            <div class="scenario-counts">${counts.map(([label, value]) => `<div class="scenario-count"><b>${esc(fmtNum(value))}</b><span>${esc(label)}</span></div>`).join('')}</div>
            <div class="scenario-entry">Entry point: ${esc(short(String(s.entry_point || 'unknown'), 70))} · ${badge(s.severity || 'high')}</div>
            <div class="btn-row">
              <button class="btn primary sm" type="button" data-action="scenario-preload" data-id="${esc(id)}">${active ? 'Reload pack' : 'Load pack'}</button>
              <button class="btn ghost sm" type="button" data-action="scenario-detail" data-id="${esc(id)}">Details</button>
            </div></div>`;
        }).join('')}</div>`;
    $('#preload-detail').innerHTML = isErr(p.scenarios) ? errBox(p.scenarios, 'Scenario packs')
      : kvHtml({ packs: list.length, active: d.active || 'none', 'active theme': d.active_theme || state.theme });
  }

  /* ---------- Actions (data-action / data-submit dispatch) ---------- */
  const ACTIONS = {
    'nav-toggle': () => {
      const on = document.body.classList.toggle('nav-open');
      $('#nav-toggle').setAttribute('aria-expanded', String(on));
    },
    'refresh': () => loadView(state.view),
    'effects': () => {
      const off = document.body.classList.toggle('no-motion');
      const b = $('#effects-btn');
      b.classList.toggle('on', !off);
      b.setAttribute('aria-pressed', String(!off));
      b.textContent = off ? 'Effects off' : 'Effects on';
      renderCurrent();
      toast(off ? 'Effects off' : 'Effects on');
    },
    'replay': () => replay(),
    'focus': () => {
      const on = document.body.classList.toggle('focus');
      const b = $('#focus-btn');
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', String(on));
      b.textContent = on ? 'Show details' : 'Focus diagrams';
      state.focusOn = on;
      renderCurrent();
      toast(on ? 'Focusing diagrams' : 'Showing all details');
    },
    'inspect-close': () => closeInspector(),
    'inspect-copy': () => {
      const text = $('#inspector-body').textContent;
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => toast('Inspector JSON copied', 'success'));
      else toast('Clipboard unavailable', 'error');
    },
    'global-search': async () => {
      const q = $('#global-search').value.trim();
      $('#log-query').value = q;
      await activate('logs');
      toast(q ? `Searching logs for "${q}"` : 'Showing recent logs');
    },
    'log-search': async () => { await loadView('logs'); toast('Log search complete', 'success'); },
    'log-export': (el) => { el.href = '/api/logs/export?' + logQueryParams(false); },
    'log-tail': () => toggleTail(),
    'log-ingest': async () => {
      const sample = {
        ts: Date.now(), service: 'siem-console', status: 'info',
        host: 'localhost', message: 'Sample event ingested from the SIEM console', source: 'console'
      };
      const r = await post('/api/ingest', { logs: [sample] });
      toast('Sample event ingested', 'success');
      await loadView(state.view === 'logs' ? 'logs' : state.view);
      return r;
    },
    'facets-refresh': async () => {
      const f = await safe(get('/api/logs/facets'), 'Facets');
      if (state.logs) state.logs.facets = f;
      renderFacets();
    },
    'logs-tab': (el) => setLogTab(el.dataset.tab),
    'logs-analytics': async () => {
      const a = await safe(get('/api/logs/analytics?' + analyticsQuery()), 'Analytics');
      if (state.logs) state.logs.analytics = a;
      setLogTab('analytics');
      renderAnalyticsPane();
    },
    'logs-patterns': async () => {
      const p = await safe(get('/api/logs/patterns?' + new URLSearchParams({ query: $('#log-query').value.trim() })), 'Patterns');
      if (state.logs) state.logs.patterns = p;
      setLogTab('patterns');
      renderPatternsPane();
    },
    'facet': async (el) => {
      const field = el.dataset.field, value = el.dataset.value;
      if (value) {
        const token = `${field}:${value}`;
        const q = $('#log-query').value.trim();
        if (!q.includes(token)) $('#log-query').value = q ? `${q} ${token}` : token;
        await loadView('logs');
      } else {
        const sel = $('#logs-group-by');
        if (!Array.from(sel.options).some((o) => o.value === field)) sel.innerHTML += `<option value="${esc(field)}">${esc(field)}</option>`;
        sel.value = field;
        setLogTab('analytics');
        await ACTIONS['logs-analytics']();
      }
    },
    'signals-filter': () => loadView('signals'),
    'signal-status': async (el) => {
      const id = el.dataset.id, status = el.dataset.status;
      const body = { status };
      if (status === 'archived') {
        const reason = $('#signals-archive-reason').value;
        if (reason) body.archive_reason = reason;
      }
      await save(`/api/signals/${encodeURIComponent(id)}`, 'PATCH', body, `Signal set to ${status}`);
    },
    'signal-assign': async (el) => {
      const id = el.dataset.id;
      const input = $(`[data-assignee-for="${CSS.escape(String(id))}"]`);
      await save(`/api/signals/${encodeURIComponent(id)}`, 'PATCH', { assignee: input ? input.value.trim() : '' }, 'Assignee updated');
    },
    'signal-playbook': (el) => {
      const sig = items(obj(state.signals).signals).find((v) => String(first(v, ['id', 'signal_id', 'uuid']) || '') === el.dataset.id);
      if (sig) renderPlaybook(obj(sig)); else toast('Signal not found in the current result set', 'error');
    },
    'signals-bulk-case': async () => {
      const ids = $$('input[data-signal-check]:checked').map((c) => c.dataset.signalCheck).filter(Boolean);
      if (!ids.length) { toast('Select at least one signal first', 'error'); return; }
      const c = await post('/api/cases', {
        title: `Case from ${ids.length} signal${ids.length === 1 ? '' : 's'}`,
        description: 'Created from the Signals Explorer bulk action', severity: 'high'
      });
      const cid = first(c, ['id', 'case_id']) || first(obj(c.case), ['id', 'case_id']);
      if (cid) {
        state.caseId = cid;
        for (const sid of ids) {
          try { await post(`/api/cases/${encodeURIComponent(cid)}/signals`, { signal_id: sid }); }
          catch (e) { toast(`Could not attach ${sid}: ${e.message}`, 'error'); }
        }
      }
      toast(`Case created from ${ids.length} signals`, 'success');
      await activate('cases');
    },
    'rule-create': async () => {
      const payload = ruleFormPayload();
      if (!payload.name) { toast('Rule name is required', 'error'); return; }
      await save('/api/rules', 'POST', payload, `Rule "${payload.name}" created`);
      $('#rule-form').reset();
    },
    'rule-validate': async () => {
      const r = await post('/api/rules/validate', ruleFormPayload());
      $('#rule-validate-out').textContent = pretty(r);
      toast('Rule validated', 'success');
    },
    'rule-validate-row': async (el) => {
      const rule = items(obj(state.rules).rules).find((v) => String(first(v, ['id', 'rule_id', 'name']) || '') === el.dataset.id) || { id: el.dataset.id };
      const r = await post('/api/rules/validate', rule);
      $('#rule-validate-out').textContent = pretty(r);
      toast('Rule validated', 'success');
    },
    'rule-toggle': (el) => save(`/api/rules/${encodeURIComponent(el.dataset.id)}`, 'PATCH',
      { enabled: el.dataset.enabled !== 'true' }, el.dataset.enabled === 'true' ? 'Rule disabled' : 'Rule enabled'),
    'rule-historical': async (el) => {
      const r = await post(`/api/rules/${encodeURIComponent(el.dataset.id)}/historical`, {});
      openInspector('Historical detection job', r);
      toast('Historical job started', 'success');
    },
    'rule-delete': (el) => save(`/api/rules/${encodeURIComponent(el.dataset.id)}`, 'DELETE', undefined, 'Rule deleted'),
    'mitre-refresh': async () => {
      const m = await safe(get('/api/mitre'), 'MITRE coverage');
      if (state.rules) state.rules.mitre = m;
      renderRules();
    },
    'case-create': async () => {
      const payload = {
        title: $('#case-title').value.trim(), severity: $('#case-severity').value,
        priority: $('#case-severity').value, assignee: $('#case-assignee').value.trim(),
        description: $('#case-description').value.trim()
      };
      if (!payload.title) { toast('Case title is required', 'error'); return; }
      const c = await post('/api/cases', payload);
      state.caseId = first(c, ['id', 'case_id']) || first(obj(c.case), ['id', 'case_id']) || null;
      toast('Case created', 'success');
      await loadView('cases');
      $('#case-form').reset();
    },
    'case-open': async (el) => { state.caseId = el.dataset.id; await loadView('cases'); },
    'case-attach-signal': async () => {
      if (!state.caseId) { toast('Open a case first', 'error'); return; }
      const sid = $('#case-signal-id').value.trim();
      if (!sid) { toast('Signal ID is required', 'error'); return; }
      await save(`/api/cases/${encodeURIComponent(state.caseId)}/signals`, 'POST', { signal_id: sid }, 'Signal attached');
      $('#case-signal-id').value = '';
    },
    'case-detach-signal': (el) => {
      if (!state.caseId) { toast('Open a case first', 'error'); return Promise.resolve(); }
      return save(`/api/cases/${encodeURIComponent(state.caseId)}/signals/${encodeURIComponent(el.dataset.id)}`, 'DELETE', undefined, 'Signal detached');
    },
    'case-add-note': async () => {
      if (!state.caseId) { toast('Open a case first', 'error'); return; }
      const text = $('#case-note-text').value.trim();
      if (!text) { toast('Note text is required', 'error'); return; }
      await save(`/api/cases/${encodeURIComponent(state.caseId)}/notes`, 'POST', { text }, 'Note added');
      $('#case-note-text').value = '';
    },
    'case-declare-incident': async () => {
      if (!state.caseId) { toast('Open a case first', 'error'); return; }
      const r = await post(`/api/cases/${encodeURIComponent(state.caseId)}/incident`, {});
      toast('Incident declared', 'success');
      openInspector('Declared incident', r);
      await activate('incidents');
    },
    'incident-create': async () => {
      const summary = $('#incident-summary').value.trim();
      const payload = {
        title: $('#incident-title').value.trim(), severity: $('#incident-severity').value,
        summary, description: summary, case_id: $('#incident-case-id').value.trim()
      };
      if (!payload.title) { toast('Incident title is required', 'error'); return; }
      await save('/api/incidents', 'POST', payload, 'Incident declared');
      $('#incident-form').reset();
    },
    'incident-update': (el) => {
      const id = el.dataset.id;
      const status = $(`[data-incident-status="${CSS.escape(String(id))}"]`);
      const severity = $(`[data-incident-severity="${CSS.escape(String(id))}"]`);
      return save(`/api/incidents/${encodeURIComponent(id)}`, 'PATCH',
        { status: status ? status.value : undefined, severity: severity ? severity.value : undefined }, 'Incident updated');
    },
    'monitor-create': async () => {
      const payload = {
        name: $('#monitor-name').value.trim(), type: $('#monitor-type').value,
        query: $('#monitor-query').value.trim(), threshold: num($('#monitor-threshold').value),
        window: num($('#monitor-window').value), window_s: num($('#monitor-window').value)
      };
      if (!payload.name) { toast('Monitor name is required', 'error'); return; }
      await save('/api/monitors', 'POST', payload, 'Monitor created');
      $('#monitor-form').reset();
    },
    'monitor-toggle': (el) => save(`/api/monitors/${encodeURIComponent(el.dataset.id)}`, 'PATCH',
      { enabled: el.dataset.enabled !== 'true' }, el.dataset.enabled === 'true' ? 'Monitor disabled' : 'Monitor enabled'),
    'monitor-downtime': async (el) => {
      const r = await post(`/api/monitors/${encodeURIComponent(el.dataset.id)}/downtime`, {});
      toast('Downtime scheduled', 'success');
      await loadView('monitors');
      return r;
    },
    'ioc-create': async () => {
      const payload = {
        indicator: $('#ioc-indicator').value.trim(), type: $('#ioc-type').value,
        confidence: num($('#ioc-confidence').value), source: $('#ioc-source').value.trim(),
        category: 'manual-entry', intention: 'suspicious',
        tags: $('#ioc-tags').value.split(',').map((s) => s.trim()).filter(Boolean)
      };
      if (!payload.indicator) { toast('Indicator is required', 'error'); return; }
      await save('/api/iocs', 'POST', payload, 'IOC added');
      $('#ioc-form').reset();
    },
    'ioc-delete': (el) => save(`/api/iocs/${encodeURIComponent(el.dataset.id)}`, 'DELETE', undefined, 'IOC deleted'),
    'pipeline-new': () => {
      $('#pipeline-edit-id').value = '';
      $('#pipeline-name').value = '';
      $('#pipeline-processors').value = '';
      $('#pipeline-enabled').value = 'true';
      $('#pipeline-form-title').textContent = 'Create pipeline';
    },
    'pipeline-edit': (el) => {
      const p = items(obj(state.pipelines).pipelines).find((v) => String(first(v, ['id', 'pipeline_id', 'name']) || '') === el.dataset.id);
      if (!p) { toast('Pipeline not found', 'error'); return; }
      const x = obj(p);
      $('#pipeline-edit-id').value = el.dataset.id;
      $('#pipeline-name').value = String(first(x, ['name', 'title']) || '');
      $('#pipeline-enabled').value = x.enabled === false ? 'false' : 'true';
      $('#pipeline-processors').value = JSON.stringify(items(first(x, ['processors', 'steps'])), null, 2);
      $('#pipeline-form-title').textContent = 'Edit pipeline';
      toast('Pipeline loaded into the form');
    },
    'pipeline-save': async () => {
      let processors;
      const raw = $('#pipeline-processors').value.trim();
      try { processors = raw ? JSON.parse(raw) : []; } catch (e) { toast('Processors must be valid JSON', 'error'); return; }
      const payload = {
        name: $('#pipeline-name').value.trim(), enabled: $('#pipeline-enabled').value === 'true', processors
      };
      if (!payload.name) { toast('Pipeline name is required', 'error'); return; }
      const id = $('#pipeline-edit-id').value.trim();
      await save(id ? `/api/pipelines/${encodeURIComponent(id)}` : '/api/pipelines', id ? 'PATCH' : 'POST', payload, 'Pipeline saved');
      ACTIONS['pipeline-new']();
    },
    'pipeline-simulate': async (el) => {
      const id = el && el.dataset && el.dataset.id ? el.dataset.id : $('#pipeline-simulate-id').value;
      if (!id) { toast('Create or select a pipeline first', 'error'); return; }
      let sample;
      try { sample = JSON.parse($('#pipeline-sample').value || '{}'); }
      catch (e) { toast('Sample event must be valid JSON', 'error'); return; }
      const r = await post(`/api/pipelines/${encodeURIComponent(id)}/simulate`, { sample });
      const output = r && r.after !== undefined ? r.after : r;
      if (state.pipelines) state.pipelines.simOutput = output;
      $('#pipeline-after').textContent = pretty(output);
      toast('Pipeline simulation complete', 'success');
    },
    'logs-archive': async () => {
      const before = epochMs($('#archive-before').value);
      const body = { tier: $('#archive-tier').value };
      if (before !== undefined) body.before_ts = before;
      await save('/api/logs/archive', 'POST', body, 'Logs archived');
    },
    'logs-rehydrate': () => save('/api/logs/rehydrate', 'POST', { tier: $('#rehydrate-tier').value }, 'Tier rehydrated'),
    'audit-filter': () => loadView('audit'),
    'audit-export': (el) => { const q = auditQuery(); el.href = '/api/audit/export' + (q ? '?' + q : ''); },
    'notebook-new': () => {
      state.notebookDraft = { id: '', title: '', content: '' };
      $('#notebook-id').value = ''; $('#notebook-title').value = ''; $('#notebook-content').value = '';
      $('#notebook-editor-state').textContent = 'New notebook';
    },
    'notebook-open': (el) => {
      const n = items(obj(state.notebooks).notebooks).find((v) => String(first(v, ['id', 'notebook_id', 'title']) || '') === el.dataset.id);
      if (!n) { toast('Notebook not found', 'error'); return; }
      const x = obj(n);
      state.notebookDraft = { id: el.dataset.id, title: String(first(x, ['title', 'name']) || ''), content: String(first(x, ['content', 'body', 'text']) || '') };
      renderNotebooks();
    },
    'notebook-save': async () => {
      const payload = { title: $('#notebook-title').value.trim(), content: $('#notebook-content').value };
      if (!payload.title) { toast('Notebook title is required', 'error'); return; }
      const id = $('#notebook-id').value.trim();
      const r = await (id ? patch(`/api/notebooks/${encodeURIComponent(id)}`, payload) : post('/api/notebooks', payload));
      state.notebookDraft = { id: id || String(first(r, ['id', 'notebook_id']) || ''), title: payload.title, content: payload.content };
      toast('Notebook saved', 'success');
      await loadView('notebooks');
    },
    'upstream-poll': async () => {
      const r = await post('/api/integrations/upstream/poll', {});
      toast('Upstream poll complete', 'success');
      openInspector('Upstream poll result', r);
      await loadView('integrations');
    },
    'gmail-sync': async () => {
      const r = await post('/api/integrations/gmail/sync', { limit: num($('#gmail-limit').value) || 10 });
      toast('Gmail sync complete', 'success');
      openInspector('Gmail sync result', r);
      await loadView('integrations');
    },
    'gmail-notify-test': async () => {
      const r = await post('/api/integrations/gmail/notify-test', {});
      toast('Test notification sent', 'success');
      openInspector('Notification test result', r);
    },
    'saved-view-create': async () => {
      const name = $('#saved-view-name').value.trim(), query = $('#saved-view-query').value.trim();
      if (!name) { toast('Saved view name is required', 'error'); return; }
      await save('/api/saved-views', 'POST', { name, query, kind: 'logs', view: 'logs' }, 'Saved view created');
      $('#saved-view-name').value = ''; $('#saved-view-query').value = '';
    },
    'saved-view-open': async (el) => {
      const v = items(state.integrations && state.integrations.views).find((x) => String(first(x, ['id', 'view_id', 'name']) || '') === el.dataset.id);
      const q = v ? String(first(v, ['query', 'filter']) || '') : '';
      $('#log-query').value = q;
      await activate('logs');
      toast('Saved view applied');
    },
    'notification-create': async () => {
      const message = $('#notification-message').value.trim(), channel = $('#notification-channel').value.trim();
      if (!message) { toast('Notification message is required', 'error'); return; }
      await save('/api/notifications', 'POST', { name: message, message, channel: channel || 'console' }, 'Notification added');
      $('#notification-message').value = '';
    },
    'suppression-create': async () => {
      const query = $('#suppression-query').value.trim(), reason = $('#suppression-reason').value.trim();
      if (!query) { toast('Suppression query is required', 'error'); return; }
      await save('/api/suppressions', 'POST', { name: query, query, reason }, 'Suppression added');
      $('#suppression-query').value = '';
    },
    'radar-refresh': () => loadView('radar'),
    'radar-node': (el) => {
      const nodes = items(obj(obj(state.radar).radar).nodes, 'nodes');
      const node = nodes.find((n) => String(obj(n).id || '') === el.dataset.id);
      if (node) openInspector(`Correlation node: ${el.dataset.id}`, node);
      else toast('Node not found in the current graph', 'error');
    },
    'traceback-asset': async (el) => {
      const id = String(el.dataset.id || '');
      if (id) {
        const prev = obj(state.traceback);
        state.traceback = { traceback: prev.traceback, architecture: prev.architecture, asset: id };
      }
      if (state.view !== 'traceback') { await activate('traceback'); return; }
      await runTraceback(id);
    },
    'traceback-run': () => runTraceback($('#traceback-asset-select').value),
    'malware-profile': (el) => {
      const profiles = items(obj(obj(state.malware).malware).profiles, 'profiles');
      const profile = profiles.find((p) => String(obj(p).name || '') === el.dataset.id);
      if (profile) openInspector(`Malware profile: ${el.dataset.id}`, profile);
      else toast('Profile not found in the current result set', 'error');
    },
    'killchain-tab': (el) => setKcTab(el.dataset.kcTab),
    'scenario-refresh': async () => {
      await loadView('preload');
      toast('Scenario packs refreshed', 'success');
    },
    'scenario-detail': async (el) => {
      const id = el.dataset.id;
      if (!id) { toast('Scenario id is missing', 'error'); return; }
      const r = await get('/api/scenarios/' + encodeURIComponent(id));
      const manifest = obj(r.scenario || r);
      const name = String(first(manifest, ['name', 'id']) || id);
      openInspector(`Scenario pack: ${name}`, r.scenario || r);
      const host = $('#preload-detail');
      if (host) host.innerHTML = kvHtml({
        id, name, theme: first(manifest, ['theme']) || 'default',
        'case type': first(manifest, ['case_type']) || 'unknown',
        'event count': fmtNum(first(manifest, ['event_count']) || items(manifest.event_sample, 'event_sample').length),
        'event sample': items(manifest.event_sample, 'event_sample').length,
        preloaded: r.preloaded === true ? 'yes' : 'no'
      });
    },
    'scenario-preload': async (el) => {
      const id = el.dataset.id;
      if (!id) { toast('Scenario id is missing', 'error'); return; }
      const result = await post('/api/scenarios/' + encodeURIComponent(id) + '/preload');
      state.scenario = result.active;
      setTheme(result.theme);
      toast(`${result.name || id} loaded: ${fmtNum(result.accepted)} accepted, ${fmtNum(result.skipped)} skipped`, 'success');
      clearViewData();
      updatePreloadStatus();
      await loadView(state.view);
    }
  };

  async function runTraceback(asset) {
    const id = String(asset || '');
    const t = await safe(get('/api/correlation/traceback' + scenarioQuery(id ? { asset: id } : {})), 'Traceback');
    const prev = obj(state.traceback);
    state.traceback = { traceback: t, architecture: prev.architecture, asset: id };
    if (state.view === 'traceback') renderTraceback();
  }

  /* ---------- Event wiring ---------- */
  function bindStatic() {
    document.addEventListener('click', (e) => {
      const nav = e.target.closest('.nav-item[data-view]');
      if (nav) { e.preventDefault(); activate(nav.dataset.view); return; }
      const inspectTarget = e.target.closest('[data-inspect]');
      const interactive = e.target.closest('button, input, select, textarea, a, label, option');
      if (inspectTarget && !e.target.closest('[data-action]') && !interactive) {
        let value;
        try { value = JSON.parse(inspectTarget.dataset.inspect); } catch (err) { value = inspectTarget.dataset.inspect; }
        openInspector(inspectTarget.dataset.title || 'Inspector', value, inspectTarget.dataset.inspectScope);
        return;
      }
      const el = e.target.closest('[data-action]');
      if (!el) return;
      if (el.tagName === 'BUTTON' && el.type === 'submit' && el.closest('form[data-submit]')) return;
      const fn = ACTIONS[el.dataset.action];
      if (!fn) return;
      if (el.tagName !== 'A') e.preventDefault();
      Promise.resolve(fn(el, e)).catch((err) => toast(`${el.dataset.action}: ${err.message}`, 'error'));
    });
    document.addEventListener('submit', (e) => {
      const form = e.target.closest('form[data-submit]');
      if (!form) return;
      e.preventDefault();
      const fn = ACTIONS[form.dataset.submit];
      if (!fn) return;
      Promise.resolve(fn(form, e)).catch((err) => toast(`${form.dataset.submit}: ${err.message}`, 'error'));
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeInspector();
      if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) {
        e.preventDefault(); $('#global-search').focus();
      }
    });
    window.addEventListener('hashchange', () => {
      const name = location.hash.replace('#', '');
      if (VIEWS[name] && name !== state.view) activate(name);
    });
    ['#log-query', '#log-range', '#log-tier'].forEach((s) => $(s).addEventListener('change', () => {
      $('#log-export-btn').href = '/api/logs/export?' + logQueryParams(false);
    }));
    ['#audit-actor', '#audit-action'].forEach((s) => $(s).addEventListener('change', () => {
      const q = auditQuery();
      $('#audit-export-btn').href = '/api/audit/export' + (q ? '?' + q : '');
    }));
    window.addEventListener('beforeunload', () => { if (state.tail) state.tail.close(); });
  }

  async function boot() {
    bindStatic();
    setTheme('default');
    const scenarios = await safe(get('/api/scenarios'), 'Scenario packs');
    if (!isErr(scenarios)) {
      state.preload = { scenarios };
      state.scenario = scenarios.active;
      if (scenarios.active_theme) setTheme(scenarios.active_theme);
      updatePreloadStatus();
    }
    const name = location.hash.replace('#', '');
    await activate(VIEWS[name] ? name : 'overview');
    health();
  }
  boot();
})();
