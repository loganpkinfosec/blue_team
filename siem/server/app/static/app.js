'use strict';
// SIEM console. Every value that came from a log/alert is inserted as text,
// never as HTML -- ingested data is attacker-controlled.

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const SVGNS = 'http://www.w3.org/2000/svg';

const state = {
  meta: null, webhooks: [], sources: new Set(), columns: [], view: 'data',
  logOffset: 0, logLimit: 100, terms: [], liveTimer: null,
  lastRes: null, lastLogs: [], hist: null, saved: [], rules: [], alertsOpen: null,
};

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}

function hs(tag, attrs, ...kids) {       // SVG-namespaced element
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}

async function api(method, path, body) {
  const opt = { method, headers: { Accept: 'application/json' } };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  if (r.status === 204) return null;
  const isJson = (r.headers.get('content-type') || '').includes('json');
  const data = isJson ? await r.json() : await r.text();
  if (!r.ok) {
    const d = isJson && data.detail;
    throw new Error(typeof d === 'string' ? d : d ? JSON.stringify(d) : `HTTP ${r.status}`);
  }
  return data;
}

let toastTimer;
function toast(msg, isErr = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = ''), isErr ? 6000 : 3000);
}
const fail = (e) => toast(e.message || String(e), true);

function loadLS(k, def) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : def; } catch { return def; } }
function saveLS(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode */ } }

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
         `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
function toLocalInput(date) {
  const off = date.getTimezoneOffset() * 60000;
  return new Date(date - off).toISOString().slice(0, 19);
}
const critBadge = (c) => h('span', { class: `crit crit-${c}` }, c);
const tacticName = (id) => (state.meta.tactics.find((t) => t.id === id) || {}).name || id;
const mitreTags = (tactics, techniques) => [
  ...(tactics || []).map((t) => h('span', { class: 'tag', title: tacticName(t) }, t)),
  ...(techniques || []).map((t) => h('span', { class: 'tag' }, t)),
];
const getPath = (obj, path) => path.split('.').reduce((cur, k) => (cur == null ? undefined : cur[k]), obj);

function renderTemplate(template, event) {
  return template.replace(/\{([\w@$.-]+)\}/g, (_, path) => {
    const v = getPath(event, path);
    return v == null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
  });
}
function eventSummary(log) {
  const p = log.payload;
  const w = state.webhooks.find((x) => x.id === log.webhook_id);
  if (w && w.summary_template) return renderTemplate(w.summary_template, p);
  for (const k of ['message', 'msg', 'summary', 'event', 'log', 'description']) {
    if (p && typeof p[k] === 'string') return p[k];
  }
  return JSON.stringify(p);
}

const escRe = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// In-page replacement for prompt()/confirm(). Resolves to the entered text (when
// `input` is given), true, or null when cancelled.
function ask({ title, text, input, ok = 'OK', danger }) {
  const dlg = $('#ask-dialog'), inp = $('#ask-input'), btn = $('#ask-ok');
  $('#ask-title').textContent = title;
  $('#ask-text').textContent = text || '';
  $('#ask-input-wrap').hidden = input == null;
  inp.required = input != null;            // a hidden required field would block submit
  inp.value = input || '';
  btn.textContent = ok;
  btn.className = danger ? 'danger' : 'primary';
  dlg.returnValue = '';
  dlg.showModal();
  return new Promise((resolve) => dlg.addEventListener('close', () =>
    resolve(dlg.returnValue !== 'ok' ? null : input != null ? inp.value.trim() : true), { once: true }));
}

// ---- column widths: drag a header's right edge (or focus it and use the arrow
// keys); double-click resets the table. Widths are kept per table and header.
const widths = loadLS('siem.widths', {});
function resizeCol(table, th, px) {
  widths[table.id] = widths[table.id] ||
    Object.fromEntries($$('thead th', table).map((t) => [t.textContent, t.offsetWidth]));
  widths[table.id][th.textContent] = Math.max(40, Math.round(px));
  saveLS('siem.widths', widths);
  sizeTable(table);
}
function sizeTable(table) {
  const saved = widths[table.id];
  let total = 0;
  for (const th of $$('thead th', table)) {
    const w = saved ? saved[th.textContent] || 160 : 0;
    th.style.width = w ? `${w}px` : '';
    total += w;
    if ($('.rz', th)) continue;
    th.append(h('span', {
      class: 'rz', role: 'separator', tabindex: 0, 'aria-orientation': 'vertical',
      'aria-label': `Resize column ${th.textContent}`, title: 'Drag to resize · double-click to reset',
      onmousedown: (e) => {
        e.preventDefault();
        const x0 = e.clientX, w0 = th.offsetWidth;
        const move = (m) => resizeCol(table, th, w0 + m.clientX - x0);
        const up = () => { removeEventListener('mousemove', move); removeEventListener('mouseup', up); };
        addEventListener('mousemove', move);
        addEventListener('mouseup', up);
      },
      ondblclick: () => { delete widths[table.id]; saveLS('siem.widths', widths); sizeTable(table); },
      onkeydown: (e) => {
        const d = { ArrowLeft: -16, ArrowRight: 16 }[e.key];
        if (d) { e.preventDefault(); resizeCol(table, th, th.offsetWidth + d); }
      },
    }));
  }
  table.classList.toggle('sized', !!saved);
  table.style.width = saved ? `${total}px` : '';
}

// Split text into text nodes and <mark>s for the positive search terms.
function highlight(text, terms) {
  const pos = (terms || []).filter((t) => !t.negate).map((t) => t.term).filter(Boolean);
  if (!pos.length) return [text];
  const re = new RegExp('(' + pos.map(escRe).join('|') + ')', 'ig');
  return String(text).split(re).map((part, i) => (i % 2 ? h('mark', null, part) : part));
}

function toggleDetail(tr, cols, build) {
  const next = tr.nextElementSibling;
  if (next && next.classList.contains('detail')) { next.remove(); return; }
  tr.after(h('tr', { class: 'detail' }, h('td', { colspan: cols }, build())));
}

function flatten(obj, prefix, out) {
  out = out || [];
  if (obj === null || typeof obj !== 'object') { out.push([prefix, obj]); return out; }
  if (Array.isArray(obj)) {
    if (!obj.length) out.push([prefix, '[]']);
    obj.forEach((v, i) => flatten(v, prefix ? `${prefix}.${i}` : String(i), out));
    return out;
  }
  const keys = Object.keys(obj);
  if (!keys.length) out.push([prefix, '{}']);
  keys.forEach((k) => flatten(obj[k], prefix ? `${prefix}.${k}` : k, out));
  return out;
}

// ---------------------------------------------------------------- tabs
function showTab(name) {
  $$('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  $$('.tab').forEach((s) => s.classList.toggle('active', s.id === `tab-${name}`));
  history.replaceState(null, '', `#${name}`);
  ({ logs: onShowLogs, alerts: loadAlerts, rules: loadRules, webhooks: loadWebhooks })[name]?.();
}

async function loadStats() {
  try {
    const s = await api('GET', '/api/stats');
    $('#stats').replaceChildren(
      h('span', null, 'Logs 24h ', h('b', null, s.logs_24h.toLocaleString())),
      h('span', null, 'Total ', h('b', null, s.logs_total.toLocaleString())),
      h('span', null, 'Rules ', h('b', null, s.rules_enabled)),
      h('span', null, 'Open alerts ', h('b', null, s.alerts_open)),
    );
    const badge = $('#badge-alerts');
    badge.hidden = !s.alerts_open;
    badge.textContent = s.alerts_open;
    // new or closed alerts: refresh the open Alerts tab, unless a row is expanded
    if (state.alertsOpen !== null && state.alertsOpen !== s.alerts_open &&
        $('#tab-alerts').classList.contains('active') && !$('#alert-table tr.detail')) loadAlerts();
    state.alertsOpen = s.alerts_open;
  } catch (e) { /* header stats are best-effort */ }
}

async function loadWebhookOptions() {
  const known = new Set(state.webhooks.map((w) => w.id));
  state.webhooks = await api('GET', '/api/webhooks');
  // keep the user's selection; collectors seen for the first time start selected
  state.sources = new Set(state.webhooks.filter((w) => !known.has(w.id) || state.sources.has(w.id)).map((w) => w.id));
  const sel = $('#rule-form [name=webhook_id]');
  const keep = sel.value;
  sel.replaceChildren(sel.options[0], ...state.webhooks.map((w) => h('option', { value: w.id }, w.name)));
  sel.value = keep;
}

// ======================================================= LOG SEARCH
async function onShowLogs() {
  await loadWebhookOptions().catch(fail);      // collectors and event counts may have changed
  renderSources();
  if (!state.lastRes) runSearch(); else loadHistogram();
}

function applyRange() {
  const v = $('#log-range').value, custom = v === 'custom';
  $('#log-start').disabled = $('#log-end').disabled = !custom;
  if (v === 'all') { $('#log-start').value = ''; $('#log-end').value = ''; }
  else if (!custom) {
    const now = new Date();
    $('#log-start').value = toLocalInput(new Date(now - Number(v) * 1000));
    $('#log-end').value = toLocalInput(now);
  }
}
function currentRange() {
  const v = $('#log-range').value;
  if (v === 'all') return { start: null, end: null };
  if (v === 'custom') {
    const s = $('#log-start').value, e = $('#log-end').value;
    return { start: s ? new Date(s).toISOString() : null, end: e ? new Date(e).toISOString() : null };
  }
  const now = new Date();
  return { start: new Date(now - Number(v) * 1000).toISOString(), end: now.toISOString() };
}

// ---- log source panel
function setSources(ids) {
  const valid = new Set(state.webhooks.map((w) => w.id));
  if (!ids || !ids.length) state.sources = new Set(valid);
  else {
    state.sources = new Set(ids.map(Number).filter((i) => valid.has(i)));
    if (!state.sources.size) state.sources = new Set(valid);
  }
  renderSources();
}
function renderSources() {
  const list = $('#src-list');
  const filter = ($('#src-filter').value || '').toLowerCase();
  const shown = state.webhooks.filter((w) => w.name.toLowerCase().includes(filter));
  if (!shown.length) {
    list.replaceChildren(h('div', { class: 'muted pad' },
      state.webhooks.length ? 'No matching sources' : 'No collectors yet.'));
  } else {
    list.replaceChildren(...shown.map((w) =>
      h('label', { class: 'src-row' },
        h('input', { type: 'checkbox', checked: state.sources.has(w.id),
          onchange: (e) => { e.target.checked ? state.sources.add(w.id) : state.sources.delete(w.id); updateSrcCount(); } }),
        h('span', { class: 'nm', title: w.name }, w.name),
        h('span', { class: 'ct' }, (w.event_count || 0).toLocaleString()))));
  }
  updateSrcCount();
}
function updateSrcCount() {
  const n = state.sources.size, m = state.webhooks.length;
  $('#src-count').textContent = `${n === m ? 'All' : n} of ${m} sources`;
}
function selectedWebhookIds() {
  const m = state.webhooks.length;
  if (!m) return [];
  if (state.sources.size === 0) return [-1];           // explicit "none" -> no results
  if (state.sources.size === m) return [];             // all -> omit (= every source)
  return [...state.sources];
}

function searchParams() {
  const p = new URLSearchParams();
  const { start, end } = currentRange();
  if (start) p.set('start', start);
  if (end) p.set('end', end);
  const q = $('#log-q').value.trim();
  if (q) p.set('q', q);
  selectedWebhookIds().forEach((id) => p.append('webhook_id', id));
  return p;
}

async function searchLogs() {
  const p = searchParams();
  p.set('limit', state.logLimit);
  p.set('offset', state.logOffset);
  p.set('sort', $('#log-sort').value);
  $('#q-error').textContent = '';
  let res;
  try { res = await api('GET', `/api/logs?${p}`); } catch (e) { $('#q-error').textContent = e.message; return; }
  renderResults(res);
}
function runSearch() { searchLogs(); loadHistogram(); }
function submitSearch() { recordRecent(); runSearch(); }

function renderHead() {
  const cols = state.columns;
  const ths = [h('th', { class: 'w-time' }, 'Time (local)'), h('th', null, 'Source'),
    h('th', { title: 'Highest criticality of the detection-rule alerts raised on this event' }, 'Severity')];
  if (cols.length) cols.forEach((c) => ths.push(h('th', null, c)));
  else ths.push(h('th', null, 'Message'));
  $('#log-head').replaceChildren(h('tr', null, ...ths));
  sizeTable($('#log-table'));
}

function renderResults(res) {
  state.lastRes = res; state.lastLogs = res.logs; state.terms = res.terms || [];
  renderHead();
  const cols = state.columns, span = 3 + (cols.length || 1);
  const tbody = $('#log-table tbody');
  if (!res.logs.length) {
    tbody.replaceChildren(h('tr', null, h('td', { colspan: span, class: 'empty' }, 'No logs match.')));
  } else {
    tbody.replaceChildren(...res.logs.map((l) => {
      const cells = [h('td', { class: 'nowrap' }, fmtTime(l.ts)), h('td', { class: 'nowrap' }, l.webhook),
        h('td', null, l.severity ? critBadge(l.severity) : h('span', { class: 'muted' }, '—'))];
      if (cols.length) {
        cols.forEach((c) => {
          const v = getPath(l.payload, c);
          cells.push(h('td', { class: 'event' }, v == null ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v)));
        });
      } else {
        cells.push(h('td', { class: 'event', title: 'Click to expand' }, highlight(eventSummary(l), state.terms)));
      }
      const tr = h('tr', { class: 'item' }, ...cells);
      tr.addEventListener('click', () => toggleDetail(tr, span, () => h('div', { class: 'detail-wrap' }, ...buildDetail(l))));
      return tr;
    }));
  }
  const from = res.logs.length ? res.offset + 1 : 0;
  $('#log-count').textContent =
    `${from}–${res.offset + res.logs.length} of ${res.total.toLocaleString()}${res.total_capped ? '+' : ''} events`;
  $('#log-stats').textContent = `${res.logs.length} shown · ${res.elapsed_ms} ms`;
  $('#log-prev').disabled = res.offset === 0;
  $('#log-next').disabled = res.offset + res.logs.length >= res.total && !res.total_capped;
  buildColPanel();
}

function buildDetail(log) {
  const pairs = flatten(log.payload, '', []);
  const fields = h('div', { class: 'fields' }, ...pairs.map(([path, val]) => {
    const vstr = val === null ? 'null' : String(val);
    return h('div', { class: 'fr' },
      h('div', { class: 'fk' },
        h('span', null, path),
        h('span', { class: 'addcol', title: 'Add as column', onclick: (e) => { e.stopPropagation(); addColumn(path); } }, '+col')),
      h('div', { class: 'fv' },
        h('span', { class: 'pivot', title: `Filter where ${path} = this value`,
          onclick: (e) => { e.stopPropagation(); pivot(path, vstr); } }, ...highlight(vstr, state.terms))));
  }));
  return [
    h('div', { class: 'detail-meta' },
      `Log #${log.id} · event time ${log.ts} · received ${log.received_at} · from ${log.source_ip} · ${log.webhook}` +
      ` · severity ${log.severity || 'none (no rule alerted on this event)'}`),
    fields,
    h('details', null, h('summary', { class: 'muted' }, 'Raw JSON'),
      h('pre', null, highlight(JSON.stringify(log.payload, null, 2), state.terms))),
  ];
}

function pivot(field, value) {
  const clause = `${field}="${String(value).replace(/"/g, '')}"`;
  const inp = $('#log-q'), cur = inp.value.trim();
  inp.value = cur ? `${cur} AND ${clause}` : clause;
  state.logOffset = 0;
  submitSearch();
}

// ---- columns
function saveColumns() { saveLS('siem.columns', state.columns); }
function addColumn(path) {
  if (!state.columns.includes(path)) { state.columns.push(path); saveColumns(); if (state.lastRes) renderResults(state.lastRes); }
}
function toggleColumn(k, on) {
  state.columns = on ? [...new Set([...state.columns, k])] : state.columns.filter((c) => c !== k);
  saveColumns();
  if (state.lastRes) renderResults(state.lastRes);
}
function discoverKeys() {
  const set = new Set(state.columns);
  (state.lastLogs || []).forEach((l) => flatten(l.payload, '', []).forEach(([p]) => set.add(p)));
  return [...set].sort();
}
function buildColPanel() {
  const panel = $('#col-panel'), keys = discoverKeys();
  if (!keys.length) { panel.replaceChildren(h('div', { class: 'col-empty' }, 'Run a search, then pick columns.')); return; }
  panel.replaceChildren(...keys.map((k) =>
    h('label', { class: 'col-opt' },
      h('input', { type: 'checkbox', checked: state.columns.includes(k), onchange: (e) => toggleColumn(k, e.target.checked) }),
      h('span', { class: 'mono' }, k))));
}

// ---- histogram
function shortTime(iso) {
  const d = new Date(iso);
  const bs = state.hist ? state.hist.bucket_seconds : 0;
  return (bs && bs < 86400)
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}
async function loadHistogram() {
  if ($('#histogram').hidden) return;
  const p = searchParams();
  p.set('buckets', '48');
  try { renderHistogram(await api('GET', `/api/logs/histogram?${p}`)); } catch (e) { /* non-fatal */ }
}
function renderHistogram(data) {
  state.hist = data;
  const el = $('#histogram');
  if (!data || !data.buckets || !data.buckets.length) {
    el.replaceChildren(h('div', { class: 'hist-head' }, h('span', null, 'No events in the selected range')));
    return;
  }
  const head = h('div', { class: 'hist-head' },
    h('span', null, `${data.total.toLocaleString()} events`),
    h('span', null, `${shortTime(data.start)} → ${shortTime(data.end)}`));
  const W = el.clientWidth || 1000, H = 74, padB = 16, innerH = H - padB - 2;
  const buckets = data.buckets, n = buckets.length, max = Math.max(1, ...buckets.map((b) => b.n)), bw = W / n;
  const bars = buckets.map((b, i) => {
    const bh = b.n ? Math.max(2, (b.n / max) * innerH) : 0;
    return hs('rect', { class: 'hx-bar', x: (i * bw + bw * 0.12).toFixed(2), y: (2 + innerH - bh).toFixed(2),
      width: Math.max(1, bw * 0.76).toFixed(2), height: bh.toFixed(2), onclick: () => zoomTo(b.t, data.bucket_seconds) },
      hs('title', null, `${fmtTime(b.t)} — ${b.n}`));
  });
  const axis = hs('line', { class: 'hx-axis', x1: 0, y1: 2 + innerH, x2: W, y2: 2 + innerH });
  const idxs = [[0, 'start', 2], [Math.floor(n / 2), 'middle', W / 2], [n - 1, 'end', W - 2]];
  const labels = idxs.map(([i, anchor, x]) =>
    hs('text', { class: 'hx-label', 'text-anchor': anchor, x, y: H - 3 }, shortTime(buckets[i].t)));
  el.replaceChildren(head, hs('svg', { width: W, height: H }, axis, ...bars, ...labels));
}
function zoomTo(tISO, secs) {
  const s = new Date(tISO), e = new Date(s.getTime() + secs * 1000);
  $('#log-range').value = 'custom'; applyRange();
  $('#log-start').value = toLocalInput(s); $('#log-end').value = toLocalInput(e);
  state.logOffset = 0; submitSearch();
}

// ---- live
function setLive(on) {
  clearInterval(state.liveTimer);
  state.liveTimer = on ? setInterval(() => {
    if ($('#tab-logs').classList.contains('active') && state.view === 'data' && state.logOffset === 0) searchLogs();
  }, 5000) : null;
}

// ---- views (Data / Analysis)
function showVtab(v) {
  state.view = v;
  $$('.vtabs button[data-vtab]').forEach((b) => b.classList.toggle('active', b.dataset.vtab === v));
  $('#vtab-data').hidden = v !== 'data';
  $('#vtab-analysis').hidden = v !== 'analysis';
}

async function runAnalysis() {
  const gb = $('#an-groupby').value.trim();
  if (!gb) { toast('Enter at least one group-by field', true); return; }
  const func = $('#an-func').value, field = $('#an-field').value.trim();
  let calc = 'count';
  if (func !== 'count') { if (!field) { toast(`Enter a field for ${func}`, true); return; } calc = `${func}:${field}`; }
  const base = $('#log-q').value.trim();
  const q = `${base} groupby(${gb}) calculate(${calc})`.trim();
  const p = new URLSearchParams();
  const { start, end } = currentRange();
  if (start) p.set('start', start);
  if (end) p.set('end', end);
  p.set('q', q);
  selectedWebhookIds().forEach((id) => p.append('webhook_id', id));
  $('#analysis-out').replaceChildren(h('div', { class: 'muted pad' }, 'Running…'));
  try { renderAnalysis(await api('GET', `/api/analysis?${p}`)); }
  catch (e) { $('#analysis-out').replaceChildren(h('div', { class: 'error pad' }, e.message)); }
}
function renderAnalysis(data) {
  const out = $('#analysis-out');
  if (!data.rows.length) { out.replaceChildren(h('div', { class: 'empty' }, 'No results.')); return; }
  const gb = data.groupby, max = Math.max(1, ...data.rows.map((r) => Number(r.value) || 0));
  const label = data.calc.field ? `${data.calc.func}(${data.calc.field})` : 'count';
  const bars = h('div', { class: 'an-bars' }, ...data.rows.map((r) => {
    const lab = gb.map((f) => (r.keys[f] == null ? '(none)' : String(r.keys[f]))).join('  ·  ');
    const v = Number(r.value) || 0;
    const fill = h('div', { class: 'fill' });
    fill.style.width = `${(v / max * 100).toFixed(1)}%`;     // CSSOM (not blocked by CSP)
    return h('div', { class: 'an-bar' },
      h('span', { class: 'lab', title: lab }, lab),
      h('div', { class: 'track' }, fill),
      h('span', { class: 'val' }, v.toLocaleString()));
  }));
  out.replaceChildren(h('div', { class: 'muted my' },
    `${data.rows.length} groups · ${label}, grouped by ${gb.join(', ')}`), bars);
}

// ---- saved / recent queries
async function loadSaved() { try { state.saved = await api('GET', '/api/saved-queries'); } catch { state.saved = []; } fillSaved(); }
function fillSaved() {
  $('#q-saved-panel').replaceChildren(...(state.saved.length ? state.saved.map((s) =>
    h('div', { class: 'saved-row' },
      h('button', { type: 'button', class: 'saved-run', title: 'Run this query',
        onclick: () => { $('#q-saved-panel').hidden = true; applySaved(s); } },
        h('b', null, s.name), h('span', { class: 'mono' }, s.query || '(all events)')),
      h('button', { type: 'button', class: 'small danger', title: 'Delete', 'aria-label': `Delete saved query ${s.name}`,
        onclick: () => deleteSaved(s) }, '✕')))
    : [h('div', { class: 'col-empty' }, 'No saved queries yet. Run a search, then press “Save query”.')]));
}
function applySaved(s) {
  $('#log-q').value = s.query || '';
  if (s.time_range) { $('#log-range').value = s.time_range; applyRange(); }
  setSources(Array.isArray(s.sources) ? s.sources : []);
  state.logOffset = 0; submitSearch();
}
async function saveQuery() {
  const range = $('#log-range'), query = $('#log-q').value;
  const name = await ask({
    title: 'Save query', input: '', ok: 'Save',
    text: `Query: ${query.trim() || '(all events)'}\nRange: ${range.selectedOptions[0].textContent}\n` +
      `Sources: ${$('#src-count').textContent}\n\nSaving under an existing name replaces that query.`,
  });
  if (!name) return;
  const old = state.saved.find((s) => s.name.toLowerCase() === name.toLowerCase());
  try {
    await api('POST', '/api/saved-queries', { name, query, time_range: range.value, sources: selectedWebhookIds() });
    if (old) await api('DELETE', `/api/saved-queries/${old.id}`);
    toast(old ? `Replaced “${name}”` : `Saved “${name}”`);
  } catch (e) { fail(e); }
  loadSaved();
}
async function deleteSaved(s) {
  if (!await ask({ title: 'Delete saved query?', text: `“${s.name}”\n${s.query || '(all events)'}`, ok: 'Delete', danger: true })) return;
  try { await api('DELETE', `/api/saved-queries/${s.id}`); toast(`Deleted “${s.name}”`); loadSaved(); } catch (e) { fail(e); }
}
function recordRecent() {
  const q = $('#log-q').value.trim();
  if (!q) return;
  let r = loadLS('siem.recent', []);
  r = [{ q, range: $('#log-range').value }, ...r.filter((x) => x.q !== q)].slice(0, 12);
  saveLS('siem.recent', r); fillRecent(r);
}
function fillRecent(r) {
  $('#q-recent').replaceChildren(h('option', { value: '' }, 'Recent…'),
    ...r.map((x, i) => h('option', { value: i }, x.q.length > 44 ? x.q.slice(0, 44) + '…' : x.q)));
}

// ---------------------------------------------------------------- alerts
async function loadAlerts() {
  const params = new URLSearchParams({ status: $('#alert-status').value });
  if ($('#alert-crit').value) params.set('criticality', $('#alert-crit').value);
  let alerts;
  try { alerts = await api('GET', `/api/alerts?${params}`); } catch (e) { return fail(e); }
  const tbody = $('#alert-table tbody');
  if (!alerts.length) {
    tbody.replaceChildren(h('tr', null, h('td', { colspan: 7, class: 'empty' }, 'No alerts.')));
    return;
  }
  tbody.replaceChildren(...alerts.map((a) => {
    const ackBtn = h('button', {
      class: 'small',
      onclick: async (ev) => {
        ev.stopPropagation();
        try { await api('POST', `/api/alerts/${a.id}/ack`, { acknowledged: !a.acknowledged }); loadAlerts(); loadStats(); }
        catch (e) { fail(e); }
      },
    }, a.acknowledged ? 'Reopen' : 'Acknowledge');
    const tr = h('tr', { class: 'item' },
      h('td', { class: 'nowrap' }, fmtTime(a.triggered_at)),
      h('td', null, critBadge(a.criticality)),
      h('td', null, a.rule_name),
      h('td', null, mitreTags(a.mitre_tactics, a.mitre_techniques)),
      h('td', { class: 'event' }, a.summary),
      h('td', { class: `st-${a.email_status}` }, a.email_status),
      h('td', null, ackBtn));
    tr.addEventListener('click', () => toggleDetail(tr, 7, () => [
      h('p', null, h('b', null, 'Description: '), a.description || '—'),
      h('p', null, h('b', null, 'Recommended action: '), a.recommended_action || '—'),
      h('p', null, h('b', null, 'MITRE: '), (a.mitre_tactics || []).map((t) => `${t} ${tacticName(t)}`).join(', ') || '—',
        (a.mitre_techniques || []).length ? ` · ${a.mitre_techniques.join(', ')}` : ''),
      h('p', null, h('b', null, 'Summary: '), a.summary),
      h('p', { class: 'muted' }, `Alert #${a.id} · ${a.trigger_type} · matches ${a.match_count}` +
        (a.log_id ? ` · log #${a.log_id}` : '') + (a.webhook ? ` · ${a.webhook}` : '')),
      h('pre', null, JSON.stringify(a.sample, null, 2)),
      a.email_detail ? h('details', null, h('summary', null, 'swaks output'), h('pre', null, a.email_detail)) : null,
    ]));
    return tr;
  }));
}

// ---------------------------------------------------------------- rules
async function loadRules() {
  try { state.rules = await api('GET', '/api/rules'); } catch (e) { return fail(e); }
  const cats = [...new Set(state.rules.map((r) => r.category).filter(Boolean))].sort();
  const sel = $('#rule-cat'), keep = sel.value;
  sel.replaceChildren(sel.options[0], ...cats.map((c) => h('option', { value: c }, c)));
  sel.value = cats.includes(keep) ? keep : '';
  $('#rule-cats').replaceChildren(...cats.map((c) => h('option', { value: c })));
  renderRules();
}

// Enable/disable and archive/restore re-save the whole rule through the normal update.
async function patchRule(r, change, done) {
  try { await api('PUT', `/api/rules/${r.id}`, { ...r, ...change }); toast(done); } catch (e) { fail(e); }
  loadRules(); loadStats();
}

function renderRules() {
  const cat = $('#rule-cat').value, archived = $('#rule-view').value === 'archived';
  const rules = state.rules.filter((r) => r.archived === archived && (!cat || r.category === cat));
  const tbody = $('#rule-table tbody');
  if (!rules.length) {
    tbody.replaceChildren(h('tr', null, h('td', { colspan: 9, class: 'empty' },
      archived ? 'No archived rules.' : cat ? 'No rules in this category.' : 'No detection rules yet.')));
    return;
  }
  const whName = (id) => (state.webhooks.find((w) => w.id === id) || {}).name || `#${id}`;
  tbody.replaceChildren(...rules.map((r) => {
    const type = r.pipeline && r.regex ? 'Pipeline + regex' : r.pipeline ? 'Pipeline' : 'Regex (real time)';
    return h('tr', { class: r.archived && 'archived' },
      h('td', null, h('b', null, r.name), r.last_error ? h('div', { class: 'error' }, r.last_error) : null),
      h('td', null, r.category || h('span', { class: 'muted' }, '—')),
      h('td', null, critBadge(r.criticality)),
      h('td', { class: 'nowrap' }, type, r.pipeline ? h('div', { class: 'muted' },
        `every ${r.interval_seconds}s, ≥${r.threshold}${r.mode === 'window' ? `, ${r.window_seconds}s window` : ''}`) : null),
      h('td', null, mitreTags(r.mitre_tactics, r.mitre_techniques)),
      h('td', null, r.webhook_id ? whName(r.webhook_id) : 'All'),
      h('td', null, h('input', {
        type: 'checkbox', checked: r.enabled, disabled: r.archived, 'aria-label': `Enable rule ${r.name}`,
        title: r.archived ? 'Archived rules never run; restore it first' : 'Disabled rules never run',
        onchange: (ev) => patchRule(r, { enabled: ev.target.checked }, `${r.name} ${ev.target.checked ? 'enabled' : 'disabled'}`),
      })),
      h('td', { class: 'nowrap', title: r.pipeline && r.watermark ? `Logs received before ${fmtTime(r.watermark)} are checked` : '' },
        r.pipeline ? fmtTime(r.last_run_at) : '—'),
      h('td', { class: 'nowrap' },
        h('button', { class: 'small', onclick: () => openRule(r) }, 'Edit'), ' ',
        h('button', { class: 'small', title: r.archived ? 'Move back to the active rules' : 'Stop running this rule and file it away',
          onclick: () => patchRule(r, { archived: !r.archived }, `${r.name} ${r.archived ? 'restored' : 'archived'}`) },
          r.archived ? 'Restore' : 'Archive'), ' ',
        h('button', {
          class: 'small danger',
          onclick: async () => {
            if (!await ask({ title: `Delete rule “${r.name}”?`, text: 'Existing alerts are kept. To keep the rule but stop it running, archive it instead.', ok: 'Delete', danger: true })) return;
            try { await api('DELETE', `/api/rules/${r.id}`); loadRules(); loadStats(); } catch (e) { fail(e); }
          },
        }, 'Delete')));
  }));
}

// Example regexes built from the newest event of the rule's scope, so the
// author sees that collector's actual field names and values.
async function ruleExamples() {
  const box = $('#rule-examples'), f = $('#rule-form').elements, id = f.webhook_id.value;
  box.replaceChildren();
  let last;
  try { last = (await api('GET', `/api/logs?limit=1${id ? `&webhook_id=${id}` : ''}`)).logs[0]; } catch { return; }
  if (f.webhook_id.value !== id) return;                 // scope changed while loading
  if (!last) { box.textContent = 'No events from this scope yet; example regexes appear once it has telemetry.'; return; }
  const use = (field, re) => { f.regex_field.value = field; f.regex.value = re; };
  const chip = (label, field, re) => h('button', { type: 'button', class: 'tag chip', title: 'Use as this rule\'s regex',
    onclick: () => use(field, re) }, `${label} ~ ${re}`);
  const short = (v) => v !== null && typeof v !== 'object' && v !== '' && String(v).length <= 80;
  const whole = Object.entries(last.payload).find(([, v]) => typeof v === 'string' && short(v));
  const fields = flatten(last.payload, '', []).filter(([p, v]) => /^[\w@$-]+(\.[\w@$-]+)*$/.test(p) && short(v)).slice(0, 12);
  box.replaceChildren(
    h('div', null, `Example regexes from the latest ${last.webhook} event (log #${last.id}); click one to use it, then Test:`),
    // the whole event is matched as compact JSON, exactly as it is stored
    whole ? chip('whole event', '', escRe(`${JSON.stringify(whole[0])}:${JSON.stringify(whole[1])}`)) : null,
    ...fields.map(([p, v]) => chip(p, p, `^${escRe(v)}$`)));
}

function openRule(rule) {
  const form = $('#rule-form');
  form.reset();
  form.dataset.id = rule ? rule.id : '';
  form.dataset.archived = rule && rule.archived ? '1' : '';
  const f = form.elements;
  $('#rule-title').textContent = rule ? `Edit rule: ${rule.name}` : 'New detection rule';
  $('#rule-error').textContent = '';
  $('#rule-test-out').hidden = true;
  const r = rule || {};
  for (const k of ['name', 'category', 'description', 'recommended_action', 'regex', 'regex_field', 'pipeline']) f[k].value = r[k] || '';
  f.criticality.value = r.criticality || 'medium';
  f.mitre_techniques.value = (r.mitre_techniques || []).join(', ');
  f.webhook_id.value = r.webhook_id || '';
  f.interval_seconds.value = r.interval_seconds ?? 300;
  f.mode.value = r.mode || 'stream';
  f.window_seconds.value = r.window_seconds ?? 300;
  f.threshold.value = r.threshold ?? 1;
  f.email_cooldown_seconds.value = r.email_cooldown_seconds ?? 300;
  f.email_enabled.checked = r.email_enabled ?? true;
  f.enabled.checked = r.enabled ?? true;
  for (const cb of $$('#rule-tactics input')) cb.checked = (r.mitre_tactics || []).includes(cb.value);
  ruleExamples();
  $('#rule-dialog').showModal();
}

function ruleFromForm() {
  const f = $('#rule-form').elements;
  return {
    name: f.name.value, category: f.category.value, archived: !!$('#rule-form').dataset.archived,
    description: f.description.value, criticality: f.criticality.value,
    recommended_action: f.recommended_action.value,
    mitre_tactics: $$('#rule-tactics input:checked').map((c) => c.value),
    mitre_techniques: f.mitre_techniques.value,
    webhook_id: f.webhook_id.value || null,
    regex: f.regex.value, regex_field: f.regex_field.value, pipeline: f.pipeline.value,
    interval_seconds: Number(f.interval_seconds.value), threshold: Number(f.threshold.value),
    mode: f.mode.value, window_seconds: Number(f.window_seconds.value),
    email_cooldown_seconds: Number(f.email_cooldown_seconds.value),
    email_enabled: f.email_enabled.checked, enabled: f.enabled.checked,
  };
}

async function saveRule(ev) {
  ev.preventDefault();
  const id = $('#rule-form').dataset.id;
  try {
    await api(id ? 'PUT' : 'POST', id ? `/api/rules/${id}` : '/api/rules', ruleFromForm());
    $('#rule-dialog').close();
    toast('Rule saved');
    loadRules(); loadStats();
  } catch (e) { $('#rule-error').textContent = e.message; }
}

async function testRule() {
  const out = $('#rule-test-out');
  $('#rule-error').textContent = '';
  out.hidden = false;
  out.textContent = 'Running…';
  try {
    const res = await api('POST', '/api/rules/test', ruleFromForm());
    const head = res.would_fire ? `WOULD FIRE — ${res.match_count} match(es)` : `would not fire — ${res.match_count} match(es)`;
    out.replaceChildren(h('b', null, head), h('div', null, JSON.stringify(res, null, 2)));
  } catch (e) { out.textContent = `Error: ${e.message}`; }
}

// ---------------------------------------------------------------- webhooks
async function loadWebhooks() {
  try { await loadWebhookOptions(); } catch (e) { return fail(e); }
  const tbody = $('#webhook-table tbody');
  if (!state.webhooks.length) {
    tbody.replaceChildren(h('tr', null, h('td', { colspan: 8, class: 'empty' }, 'No data collectors yet.')));
    return;
  }
  tbody.replaceChildren(...state.webhooks.map((w) => h('tr', null,
    h('td', null, h('b', null, w.name)),
    h('td', null, h('code', null, w.ingest_url)),
    h('td', null, w.description || h('span', { class: 'muted' }, '—'),
      w.timestamp_field ? h('div', { class: 'muted' }, 'time: ', h('code', null, w.timestamp_field)) : null,
      w.summary_template ? h('div', { class: 'muted' }, 'summary: ', h('code', null, w.summary_template)) : null),
    h('td', { class: 'nowrap mono' }, `…${w.token_hint}`),
    h('td', null, w.event_count.toLocaleString()),
    h('td', { class: 'nowrap' }, fmtTime(w.last_event_at)),
    h('td', null, h('input', {
      type: 'checkbox', checked: w.enabled,
      onchange: async (ev) => {
        try { await api('PATCH', `/api/webhooks/${w.id}`, { enabled: ev.target.checked }); toast(`${w.name} ${ev.target.checked ? 'enabled' : 'disabled'}`); }
        catch (e) { ev.target.checked = !ev.target.checked; fail(e); }
      },
    })),
    h('td', { class: 'nowrap' },
      h('button', { class: 'small', onclick: () => openWebhook(w) }, 'Edit'), ' ',
      h('button', {
        class: 'small',
        onclick: async () => {
          if (!await ask({ title: `Rotate the token for “${w.name}”?`, text: 'The current token stops working immediately.', ok: 'Rotate token', danger: true })) return;
          try { showSecret(await api('POST', `/api/webhooks/${w.id}/rotate`, {})); loadWebhooks(); } catch (e) { fail(e); }
        },
      }, 'Rotate token'), ' ',
      h('button', {
        class: 'small danger',
        onclick: async () => {
          if (!await ask({ title: `Delete collector “${w.name}”?`, text: 'Senders using its token will be rejected.', ok: 'Delete', danger: true })) return;
          try { await api('DELETE', `/api/webhooks/${w.id}`); loadWebhooks(); } catch (e) { fail(e); }
        },
      }, 'Delete')))));
}

function showSecret(w) {
  $('#sec-url').textContent = w.ingest_url;
  $('#sec-token').textContent = w.token;
  $('#sec-curl').textContent = `curl --cacert siem.crt -X POST '${w.ingest_url}' ` +
    `-H 'Authorization: Bearer ${w.token}' -H 'Content-Type: application/json' ` +
    `-d '{"message": "hello from curl"}'`;
  $('#sec-py').textContent = `requests.post('${w.ingest_url}', json={'message': 'hello from python'}, ` +
    `headers={'Authorization': 'Bearer ${w.token}'}, verify='siem.crt').raise_for_status()`;
  $('#wh-secret').hidden = false;
  $('#wh-secret').scrollIntoView({ behavior: 'smooth' });
}

async function createWebhook(ev) {
  ev.preventDefault();
  try {
    const w = await api('POST', '/api/webhooks', {
      name: $('#wh-name').value, description: $('#wh-desc').value,
      timestamp_field: $('#wh-tsfield').value, summary_template: $('#wh-summary').value,
    });
    ev.target.reset();
    showSecret(w);
    loadWebhooks(); loadStats();
  } catch (e) { fail(e); }
}

function openWebhook(w) {
  const form = $('#wh-edit-form');
  form.dataset.id = w.id;
  const f = form.elements;
  for (const k of ['name', 'description', 'timestamp_field', 'summary_template']) f[k].value = w[k] || '';
  $('#wh-edit-title').textContent = `Edit collector: ${w.name}`;
  $('#wh-edit-error').textContent = '';
  $('#wh-dialog').showModal();
}

async function saveWebhook(ev) {
  ev.preventDefault();
  const form = $('#wh-edit-form'), f = form.elements, body = {};
  for (const k of ['name', 'description', 'timestamp_field', 'summary_template']) body[k] = f[k].value;
  try {
    await api('PATCH', `/api/webhooks/${form.dataset.id}`, body);
    $('#wh-dialog').close();
    toast('Collector saved');
    loadWebhooks();
  } catch (e) { $('#wh-edit-error').textContent = e.message; }
}

async function copyText(id) {
  const txt = $(`#${id}`).textContent;
  try { await navigator.clipboard.writeText(txt); toast('Copied'); }
  catch { const r = document.createRange(); r.selectNodeContents($(`#${id}`)); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Selected — press Ctrl+C'); }
}

// ---------------------------------------------------------------- init
async function init() {
  state.columns = loadLS('siem.columns', []);
  state.meta = await api('GET', '/api/meta');
  $('#email-info').textContent = `Alerts e-mail ${state.meta.email_to} from ${state.meta.email_from} via ${state.meta.smtp_server}`;
  const critOpts = state.meta.criticalities.map((c) => h('option', { value: c }, c));
  $('#alert-crit').append(...critOpts.map((o) => o.cloneNode(true)));
  $('#rule-form [name=criticality]').append(...critOpts);
  $('#rule-tactics').replaceChildren(...state.meta.tactics.map((t) =>
    h('label', null, h('input', { type: 'checkbox', value: t.id }), `${t.id} ${t.name}`)));

  // tabs
  $$('#tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));

  // log search wiring
  $('#log-range').addEventListener('change', applyRange);
  $('#log-form').addEventListener('submit', (e) => { e.preventDefault(); state.logOffset = 0; submitSearch(); });
  $('#log-sort').addEventListener('change', () => { state.logOffset = 0; searchLogs(); });
  $('#log-prev').addEventListener('click', () => { state.logOffset = Math.max(0, state.logOffset - state.logLimit); searchLogs(); });
  $('#log-next').addEventListener('click', () => { state.logOffset += state.logLimit; searchLogs(); });
  $('#log-live').addEventListener('change', (e) => setLive(e.target.checked));
  $('#src-filter').addEventListener('input', renderSources);
  $('#src-clear').addEventListener('click', () => { state.sources.clear(); renderSources(); });
  $$('.vtabs button[data-vtab]').forEach((b) => b.addEventListener('click', () => showVtab(b.dataset.vtab)));
  $('#hist-toggle').addEventListener('click', () => {
    const hist = $('#histogram'); hist.hidden = !hist.hidden;
    $('#hist-toggle').textContent = hist.hidden ? 'Show timeline' : 'Hide timeline';
    if (!hist.hidden) loadHistogram();
  });
  $('#col-btn').addEventListener('click', () => { $('#col-panel').hidden = !$('#col-panel').hidden; });
  // a click outside a popover's own menu closes it
  document.addEventListener('click', (e) => $$('.col-panel').forEach((p) => { if (!p.parentNode.contains(e.target)) p.hidden = true; }));
  $('#analysis-form').addEventListener('submit', (e) => { e.preventDefault(); runAnalysis(); });
  $('#an-func').addEventListener('change', (e) => { $('#an-field-wrap').hidden = e.target.value === 'count'; });
  $('#q-save').addEventListener('click', saveQuery);
  $('#q-saved-btn').addEventListener('click', () => { $('#q-saved-panel').hidden = !$('#q-saved-panel').hidden; });
  $('#q-recent').addEventListener('change', (e) => {
    const r = loadLS('siem.recent', [])[Number(e.target.value)];
    if (r) { $('#log-q').value = r.q; if (r.range) { $('#log-range').value = r.range; applyRange(); } state.logOffset = 0; runSearch(); }
    e.target.value = '';
  });

  // alerts / rules / webhooks wiring
  $('#alert-form').addEventListener('submit', (e) => { e.preventDefault(); loadAlerts(); });
  $('#alert-status').addEventListener('change', loadAlerts);
  $('#alert-crit').addEventListener('change', loadAlerts);
  $('#rule-cat').addEventListener('change', renderRules);
  $('#rule-view').addEventListener('change', renderRules);
  $('#rule-form [name=webhook_id]').addEventListener('change', ruleExamples);
  $('#ask-cancel').addEventListener('click', () => $('#ask-dialog').close());
  $$('table.grid').forEach(sizeTable);
  $('#email-test').addEventListener('click', async () => {
    toast('Sending test e-mail…');
    try {
      const r = await api('POST', '/api/email/test', {});
      toast(r.ok ? `Test e-mail accepted for ${r.to}` : `Test e-mail failed: ${r.detail.split(' | ').slice(-2).join(' | ')}`, !r.ok);
    } catch (e) { fail(e); }
  });
  $('#rule-new').addEventListener('click', () => openRule(null));
  $('#rule-form').addEventListener('submit', saveRule);
  $('#rule-test').addEventListener('click', testRule);
  $('#rule-cancel').addEventListener('click', () => $('#rule-dialog').close());
  $('#webhook-form').addEventListener('submit', createWebhook);
  $('#wh-edit-form').addEventListener('submit', saveWebhook);
  $('#wh-edit-cancel').addEventListener('click', () => $('#wh-dialog').close());
  $('#sec-close').addEventListener('click', () => { $('#wh-secret').hidden = true; $('#sec-token').textContent = ''; });
  $$('[data-copy]').forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copy)));
  let rt;
  window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { if (state.hist) renderHistogram(state.hist); }, 150); });

  applyRange();
  await loadWebhookOptions().catch(fail);
  await loadSaved();
  fillRecent(loadLS('siem.recent', []));
  loadStats();
  setInterval(loadStats, 15000);
  const initial = location.hash.slice(1);
  showTab(['logs', 'alerts', 'rules', 'webhooks'].includes(initial) ? initial : 'logs');
}

init().catch(fail);
