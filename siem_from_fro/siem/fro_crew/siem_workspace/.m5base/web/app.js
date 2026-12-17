/* SIEM web UI. Plain JS, no inline handlers, DOM built only with createElement/textContent
 * (never innerHTML) so server-supplied strings cannot inject markup. CSP: default-src 'self'.
 * ?mock=1 loads /mock.js (fake backend); it is never loaded otherwise. */
(function () {
  'use strict';

  var CATEGORIES = { network: 'Network', endpoint: 'Endpoint', service: 'Service', third_party: 'Third party', misc: 'Misc' };
  var NAME_MAX = 128, DESC_MAX = 1024, EVENT_LIMIT = 20, RAW_PREVIEW = 2000, SEARCH_LIMIT = 200, ALERT_LIMIT = 100;

  var $ = function (id) { return document.getElementById(id); };
  var doFetch = function (url, opts) { return (window.SIEM_MOCK_FETCH || window.fetch.bind(window))(url, opts); };
  var state = { hooks: [], open: Object.create(null) };

  /* ---------- helpers ---------- */
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function show(node, on) { node.hidden = !on; }
  function setMsg(node, msg) { node.textContent = msg || ''; show(node, !!msg); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function charLen(s) { var n = 0; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); if (c >= 0xD800 && c <= 0xDBFF) i++; n++; } return n; }

  function fmtTime(v) {
    if (v === null || v === undefined || v === '') return '—';
    var d = new Date(typeof v === 'number' ? v : String(v));
    if (isNaN(d.getTime())) return String(v);
    return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z');
  }

  function api(method, path, body) {
    var opts = { method: method, credentials: 'same-origin', headers: { 'X-SIEM-CSRF': '1', 'Accept': 'application/json' } };
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    return doFetch(path, opts).then(function (r) {
      if (r.status === 401 && path !== '/api/login') { showLogin('Session expired. Please sign in again.'); throw new Error('handled'); }
      if (r.status === 503) setMsg($('app-error'), 'Database unavailable (db_unavailable). The server cannot reach MongoDB; retry shortly.');
      if (r.status !== 403) return r;
      // 403 forbidden_origin is not an expired session: report it inline, never bounce to login.
      return r.clone().json().catch(function () { return null; }).then(function (j) {
        if (!j || j.error !== 'forbidden_origin') return r;
        setMsg($('view-app').hidden ? $('login-error') : $('app-error'), 'Request blocked (forbidden_origin): this page was opened via an address the server does not accept. Open the app via its configured URL (base_url) and try again.');
        throw new Error('handled');
      });
    });
  }
  function errText(r) {
    return r.text().then(function (t) {
      try { var j = JSON.parse(t); if (j && j.message) return String(j.message); } catch (e) { /* not JSON */ }
      return 'Request failed (' + r.status + ')';
    }, function () { return 'Request failed (' + r.status + ')'; });
  }

  function copyText(text, btn) {
    var done = function (ok) {
      var old = btn.dataset.label || btn.textContent;
      btn.dataset.label = old;
      btn.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(function () { btn.textContent = old; }, 1500);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallbackCopy(text)); });
    } else done(fallbackCopy(text));
  }
  function fallbackCopy(text) {
    var ta = el('textarea'); ta.value = text; ta.setAttribute('readonly', '');
    ta.className = 'offscreen'; document.body.appendChild(ta); ta.select();
    var ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta); return ok;
  }

  /* ---------- views ---------- */
  function showLogin(msg) {
    show($('view-app'), false); show($('view-login'), true);
    $('created-box').hidden = true;
    state.hooks = []; state.open = Object.create(null); clear($('hooks-body'));
    $('login-key').value = '';
    setMsg($('login-error'), msg || '');
    $('login-key').focus();
  }
  function showApp() {
    show($('view-login'), false); show($('view-app'), true);
    loadHooks().then(route);
  }

  /* ---------- webhooks table ---------- */
  function loadHooks() {
    show($('loading'), true); setMsg($('app-error'), '');
    return api('GET', '/api/webhooks').then(function (r) {
      if (!r.ok) return errText(r).then(function (m) { throw new Error(m); });
      return r.json();
    }).then(function (list) {
      if (!Array.isArray(list)) throw new Error('Unexpected response from server');
      state.hooks = list; renderHooks();
    }).catch(function (e) {
      if (e && e.message === 'handled') return;
      setMsg($('app-error'), 'Could not load webhooks: ' + (e && e.message ? e.message : 'network error'));
    }).then(function () { show($('loading'), false); });
  }

  function renderHooks() {
    var body = $('hooks-body'); clear(body);
    var list = state.hooks;
    $('count').textContent = list.length ? '(' + list.length + ')' : '';
    show($('empty'), list.length === 0);
    show($('hooks-table'), list.length > 0);
    list.forEach(function (h) {
      var id = String(h.id);
      var tr = el('tr', 'hook');
      var tdName = el('td', 'name'); tdName.appendChild(el('div', null, h.name));
      if (h.description) tdName.appendChild(el('div', 'desc', h.description));
      tr.appendChild(tdName);

      var tdCat = el('td'); var cat = String(h.category);
      tdCat.appendChild(el('span', 'pill ' + (CATEGORIES[cat] ? cat : 'misc'), CATEGORIES[cat] || cat)); tr.appendChild(tdCat);

      var tdAl = el('td'); tdAl.appendChild(el('span', 'pill ' + (h.alert_on_hit ? 'on' : 'off'), h.alert_on_hit ? 'yes' : 'no')); tr.appendChild(tdAl);
      tr.appendChild(el('td', 'num', h.hit_count === undefined ? 0 : h.hit_count));
      tr.appendChild(el('td', null, fmtTime(h.created_at)));

      var tdUrl = el('td', 'url'); var code = el('code', null, h.url); code.title = String(h.url);
      tdUrl.appendChild(code); tdUrl.appendChild(document.createTextNode(' '));
      var cp = el('button', 'btn small', 'Copy'); cp.type = 'button';
      cp.addEventListener('click', function () { copyText(String(h.url), cp); });
      tdUrl.appendChild(cp); tr.appendChild(tdUrl);

      var tdAct = el('td', 'actions');
      var ev = el('button', 'btn small', state.open[id] ? 'Hide events' : 'Events'); ev.type = 'button';
      ev.addEventListener('click', function () { toggleEvents(id); });
      var del = el('button', 'btn small danger', 'Delete'); del.type = 'button';
      del.addEventListener('click', function () { deleteHook(h); });
      tdAct.appendChild(ev); tdAct.appendChild(del); tr.appendChild(tdAct);
      body.appendChild(tr);

      if (state.open[id]) body.appendChild(eventsRow(id, h.name));
    });
  }

  function deleteHook(h) {
    if (!window.confirm('Delete webhook "' + h.name + '"?\nThe URL stops accepting events immediately.')) return;
    api('DELETE', '/api/webhooks/' + encodeURIComponent(String(h.id))).then(function (r) {
      if (r.status === 204 || r.ok) { delete state.open[String(h.id)]; return loadHooks(); }
      return errText(r).then(function (m) { setMsg($('app-error'), 'Delete failed: ' + m); });
    }).catch(function (e) { if (!e || e.message !== 'handled') setMsg($('app-error'), 'Delete failed: network error'); });
  }

  /* ---------- events panel ---------- */
  function toggleEvents(id) {
    if (state.open[id]) delete state.open[id]; else state.open[id] = true;
    renderHooks();
  }
  function eventsRow(id, name) {
    var tr = el('tr', 'events-row'); var td = el('td'); td.colSpan = 7;
    var head = el('div', 'events-head');
    head.appendChild(el('strong', null, 'Recent events — ' + name));
    var rf = el('button', 'btn small', 'Reload'); rf.type = 'button'; head.appendChild(rf);
    var list = el('div', 'event-list');
    td.appendChild(head); td.appendChild(list); tr.appendChild(td);
    var load = function () {
      clear(list); list.appendChild(el('p', 'muted', 'Loading…'));
      api('GET', '/api/events?webhook=' + encodeURIComponent(id) + '&limit=' + EVENT_LIMIT).then(function (r) {
        if (!r.ok) return errText(r).then(function (m) { throw new Error(m); });
        return r.json();
      }).then(function (data) {
        var evs = Array.isArray(data) ? data : (data && Array.isArray(data.events) ? data.events : null);
        if (!evs) throw new Error('Unexpected response');
        clear(list);
        if (!evs.length) { list.appendChild(el('p', 'muted', 'No events received yet.')); return; }
        evs.forEach(function (e) { list.appendChild(eventNode(e)); });
      }).catch(function (e) {
        if (e && e.message === 'handled') return;
        clear(list); list.appendChild(el('p', 'error', 'Could not load events: ' + (e && e.message ? e.message : 'network error')));
      });
    };
    rf.addEventListener('click', load);
    load();
    return tr;
  }
  function rawHex(bin) {
    var out = [], lim = Math.min(bin.length, RAW_PREVIEW / 3);
    for (var i = 0; i < lim; i++) out.push((bin.charCodeAt(i) < 16 ? '0' : '') + bin.charCodeAt(i).toString(16));
    return out.join(' ') + (bin.length > lim ? ' …' : '');
  }
  function eventNode(e) {
    var box = el('div', 'event'); var meta = el('div', 'meta');
    meta.appendChild(el('span', null, fmtTime(e.received_at)));
    if (e.src_ip) meta.appendChild(el('span', 'mono', e.src_ip));
    if (e.content_type) meta.appendChild(el('span', null, e.content_type));
    if (e.size !== undefined) meta.appendChild(el('span', null, e.size + ' B'));
    box.appendChild(meta);
    var raw = e.raw === undefined || e.raw === null ? '' : String(e.raw);
    if (e.raw_encoding === 'base64') {
      meta.appendChild(el('span', null, 'binary (base64)'));
      try { raw = rawHex(atob(raw)); } catch (x) { /* keep base64 text */ }
    }
    var cut = raw.length > RAW_PREVIEW;
    box.appendChild(el('pre', null, cut ? raw.slice(0, RAW_PREVIEW) + '\n… (truncated)' : raw));
    return box;
  }

  /* ---------- create form ---------- */
  function openCreate() {
    $('create-form').reset(); ['e-name', 'e-desc', 'create-error'].forEach(function (i) { setMsg($(i), ''); });
    $('create-submit').disabled = false;
    var d = $('create-dialog');
    if (typeof d.showModal === 'function') d.showModal(); else d.setAttribute('open', '');
    $('f-name').focus();
  }
  function closeCreate() {
    var d = $('create-dialog');
    if (typeof d.close === 'function') d.close(); else d.removeAttribute('open');
  }
  function validateCreate() {
    var name = $('f-name').value.trim(), desc = $('f-desc').value, ok = true;
    var nl = charLen(name);
    if (nl < 1 || nl > NAME_MAX) { setMsg($('e-name'), 'Name must be 1–' + NAME_MAX + ' characters.'); ok = false; } else setMsg($('e-name'), '');
    if (charLen(desc) > DESC_MAX) { setMsg($('e-desc'), 'Description must be at most ' + DESC_MAX + ' characters.'); ok = false; } else setMsg($('e-desc'), '');
    var cat = $('f-cat').value;
    if (!CATEGORIES[cat]) { setMsg($('create-error'), 'Choose a valid category.'); ok = false; }
    return ok ? { name: name, description: desc.trim(), category: cat, alert_on_hit: $('f-alert').checked } : null;
  }
  function submitCreate(ev) {
    ev.preventDefault();
    var payload = validateCreate(); if (!payload) return;
    setMsg($('create-error'), ''); $('create-submit').disabled = true;
    api('POST', '/api/webhooks', payload).then(function (r) {
      if (r.status !== 201 && !r.ok) return errText(r).then(function (m) { throw new Error(m); });
      return r.json();
    }).then(function (res) {
      if (!res || typeof res.url !== 'string') throw new Error('Unexpected response from server');
      closeCreate();
      $('created-url').value = res.url; show($('created-box'), true);
      return loadHooks();
    }).catch(function (e) {
      if (e && e.message === 'handled') { closeCreate(); return; }
      setMsg($('create-error'), 'Could not create webhook: ' + (e && e.message ? e.message : 'network error'));
    }).then(function () { $('create-submit').disabled = false; });
  }

  /* ---------- login / logout ---------- */
  function submitLogin(ev) {
    ev.preventDefault();
    var key = $('login-key').value;
    if (!key) { setMsg($('login-error'), 'Enter the admin key.'); return; }
    setMsg($('login-error'), ''); $('login-btn').disabled = true;
    api('POST', '/api/login', { key: key }).then(function (r) {
      if (r.status === 204 || r.ok) { $('login-key').value = ''; showApp(); return; }
      if (r.status === 401 || r.status === 403) { setMsg($('login-error'), 'Invalid admin key.'); return; }
      if (r.status === 429) {
        var ra = parseInt(r.headers.get('Retry-After'), 10);
        setMsg($('login-error'), 'Too many failed attempts. Please wait ' + (ra > 0 ? ra + ' second' + (ra === 1 ? '' : 's') : 'a moment') + ' and try again.');
        return;
      }
      return errText(r).then(function (m) { setMsg($('login-error'), m); });
    }).catch(function (e) { if (!e || e.message !== 'handled') setMsg($('login-error'), 'Network error. Try again.'); })
      .then(function () { $('login-btn').disabled = false; });
  }
  function logout() {
    api('POST', '/api/logout').catch(function () { /* ignore */ }).then(function () { showLogin(''); });
  }

  /* ---------- pages (webhooks | search | rules | alerts) ---------- */
  var PAGES = ['hooks', 'search', 'rules', 'alerts'];
  var HINTS = {
    simple: 'Terms joined by AND / OR (space = AND, AND binds tighter). "quoted phrase"; ? = any byte; {41 41 ?? 42} = hex bytes. Case-sensitive.',
    nosql: 'MongoDB filter on the event, e.g. {"body.user":"root"}. Operators like $where are rejected.'
  };
  var RULE_HINTS = {
    simple: 'Text such as cmd.exe (? = any byte, \\? = literal ?). Case-sensitive. One pattern per rule; for byte patterns choose Hex.',
    hex: 'Hex bytes such as 41 41 ?? 11 42 (?? = any byte). No braces needed.',
    nosql: 'MongoDB filter, e.g. {"body.user":"root"}. Checked by a periodic sweep, not instantly.'
  };
  var MODES = { simple: 'Text', hex: 'Hex', nosql: 'NoSQL' };
  var pages = { cur: 'hooks' };

  /* hash routes: #webhooks #search #rules #alerts #event/<24hex>[?alert=<24hex>] */
  function route() {
    var h = location.hash.slice(1), m = /^event\/([0-9a-f]{24})(?:\?alert=([0-9a-f]{24}))?$/.exec(h);
    if (!m) { showPage(PAGES.indexOf(h) > 0 ? h : 'hooks'); return; }
    showPage('search'); show($('ev-card'), true);
    // Responses that land after the hash moved on belong to another view; drop them.
    function put(id, s) { if (location.hash.slice(1) === h) $(id).textContent = s; }
    $('ev-id').textContent = m[1]; $('ev-ref').textContent = ''; $('ev-json').textContent = 'Loading…';
    api('GET', '/api/events/' + m[1]).then(function (r) {
      if (r.status === 404) throw new Error('Event not found.');
      return jsonOrThrow(r);
    }).then(function (e) { put('ev-json', JSON.stringify(e, null, 2)); })
      .catch(function (e) { put('ev-json', failMsg('', e) || ''); });
    if (!m[2]) return;
    // Alert reference is looked up by id so a refreshed or shared link shows server data, not hash text.
    api('GET', '/api/alerts?all=1&limit=500').then(jsonOrThrow).then(function (res) {
      var a = (res && Array.isArray(res.alerts) ? res.alerts : []).filter(function (x) { return x.id === m[2] && x.event_id === m[1]; })[0];
      put('ev-ref', a ? 'Alert: rule "' + a.rule_name + '" (' + (MODES[a.mode] || a.mode) + ') matched at ' + fmtTime(a.matched_at) +
        (a.offset !== undefined ? ', offset ' + a.offset : '') : 'Alert ' + m[2] + ' is not among the latest 500 alerts.');
    }).catch(function (e) { put('ev-ref', failMsg('Could not load alert: ', e) || ''); });
  }

  function showPage(name) {
    pages.cur = name;
    PAGES.forEach(function (p) { show($('page-' + p), p === name); });
    Array.prototype.forEach.call($('nav').children, function (b) { b.classList.toggle('active', b.dataset.page === name); });
    show($('btn-create'), name === 'hooks');
    setMsg($('app-error'), '');
    if (name === 'hooks') renderHooks();
    else if (name === 'search') { renderSearchHooks(); show($('ev-card'), false); }
    else if (name === 'rules') loadRules();
    else loadAlerts();
  }
  function failMsg(prefix, e) { return e && e.message === 'handled' ? null : prefix + (e && e.message ? e.message : 'network error'); }
  function hookById(id) { for (var i = 0; i < state.hooks.length; i++) if (state.hooks[i].id === id) return state.hooks[i]; return null; }
  function hookName(id) { var h = hookById(id); return h ? h.name : String(id || '—'); }
  function catPill(c) { c = String(c || 'misc'); return el('span', 'pill ' + (CATEGORIES[c] ? c : 'misc'), CATEGORIES[c] || c); }
  function checkedVals(box) { return Array.prototype.filter.call(box.querySelectorAll('input'), function (i) { return i.checked; }).map(function (i) { return i.value; }); }
  function modeOf(name) { return document.querySelector('input[name="' + name + '"]:checked').value; }
  function fillCats(box, onChange) {
    Object.keys(CATEGORIES).forEach(function (c) {
      var l = el('label', 'check'), i = el('input'); i.type = 'checkbox'; i.value = c;
      if (onChange) i.addEventListener('change', onChange);
      l.appendChild(i); l.appendChild(document.createTextNode(' ' + CATEGORIES[c])); box.appendChild(l);
    });
  }
  function jsonOrThrow(r) { return r.ok ? r.json() : errText(r).then(function (m) { throw new Error(m); }); }

  /* search */
  function renderSearchHooks() {
    var sel = $('s-hooks'), cats = checkedVals($('s-cats')), keep = Array.prototype.filter.call(sel.options, function (o) { return o.selected; }).map(function (o) { return o.value; });
    clear(sel);
    state.hooks.forEach(function (h) {
      if (cats.length && cats.indexOf(h.category) < 0) return;
      var o = el('option', null, h.name + ' (' + (CATEGORIES[h.category] || h.category) + ')'); o.value = h.id; o.selected = keep.indexOf(h.id) >= 0; sel.appendChild(o);
    });
  }
  function isoOrNull(v) { if (!v) return null; var d = new Date(v); return isNaN(d.getTime()) ? undefined : d.toISOString(); }
  function submitSearch(ev) {
    ev.preventDefault();
    var q = $('s-q').value.trim(), from = isoOrNull($('s-from').value), to = isoOrNull($('s-to').value);
    if (!q) { setMsg($('s-error'), 'Enter a query.'); return; }
    if (from === undefined || to === undefined) { setMsg($('s-error'), 'Invalid date.'); return; }
    var body = { mode: modeOf('s-mode'), q: q, limit: SEARCH_LIMIT }, cats = checkedVals($('s-cats'));
    var hooks = Array.prototype.filter.call($('s-hooks').options, function (o) { return o.selected; }).map(function (o) { return o.value; });
    if (cats.length) body.categories = cats;
    if (hooks.length) body.webhooks = hooks;
    if (from) body.from = from;
    if (to) body.to = to;
    setMsg($('s-error'), ''); $('s-info').textContent = 'Searching…'; $('s-go').disabled = true;
    api('POST', '/api/search', body).then(jsonOrThrow).then(function (res) {
      if (!res || !Array.isArray(res.events)) throw new Error('Unexpected response from server');
      renderResults(res.events);
      $('s-info').textContent = res.events.length + ' result' + (res.events.length === 1 ? '' : 's') + ', scanned ' + res.scanned + (res.truncated ? ' (truncated: narrow the time range or categories)' : '');
    }).catch(function (e) {
      $('s-info').textContent = '';
      var m = failMsg('', e); if (m !== null) setMsg($('s-error'), m);
    }).then(function () { $('s-go').disabled = false; });
  }
  function renderResults(evs) {
    var body = $('s-body'); clear(body);
    show($('s-table'), evs.length > 0); show($('s-empty'), evs.length === 0);
    evs.forEach(function (e) {
      var tr = el('tr', 'res'), det = null;
      tr.appendChild(el('td', null, fmtTime(e.received_at)));
      var tc = el('td'); tc.appendChild(catPill(e.category)); tr.appendChild(tc);
      tr.appendChild(el('td', null, hookName(e.webhook_id)));
      tr.appendChild(el('td', 'mono', e.src_ip || '—'));
      tr.appendChild(el('td', 'num', e.size === undefined ? '—' : e.size));
      tr.appendChild(el('td', 'muted', 'raw ▾'));
      tr.addEventListener('click', function () {
        if (det) { body.removeChild(det); det = null; return; }
        det = el('tr', 'events-row'); var td = el('td'); td.colSpan = 6; td.appendChild(eventNode(e)); det.appendChild(td);
        body.insertBefore(det, tr.nextSibling);
      });
      body.appendChild(tr);
    });
  }

  /* rules */
  function loadRules() {
    api('GET', '/api/rules').then(jsonOrThrow).then(function (list) {
      if (!Array.isArray(list)) throw new Error('Unexpected response from server');
      var body = $('r-body'); clear(body);
      $('r-count').textContent = list.length ? '(' + list.length + ')' : '';
      show($('r-table'), list.length > 0); show($('r-empty'), list.length === 0);
      list.forEach(function (r) {
        var tr = el('tr', 'hook');
        tr.appendChild(el('td', null, r.name));
        tr.appendChild(el('td', null, MODES[r.mode] || r.mode));
        var p = String(r.pattern); tr.appendChild(el('td', 'pat', p.length > 300 ? p.slice(0, 300) + '…' : p));
        var tc = el('td'); var cs = Array.isArray(r.categories) ? r.categories : [];
        if (!cs.length) tc.appendChild(el('span', 'muted', 'all')); cs.forEach(function (c) { tc.appendChild(catPill(c)); tc.appendChild(document.createTextNode(' ')); });
        tr.appendChild(tc);
        var te = el('td'); te.appendChild(el('span', 'pill ' + (r.enabled ? 'on' : 'off'), r.enabled ? 'yes' : 'no')); tr.appendChild(te);
        tr.appendChild(el('td', null, fmtTime(r.created_at)));
        var ta = el('td', 'actions'), del = el('button', 'btn small danger', 'Delete'); del.type = 'button';
        del.addEventListener('click', function () { deleteRule(r); });
        ta.appendChild(del); tr.appendChild(ta); body.appendChild(tr);
      });
    }).catch(function (e) { var m = failMsg('Could not load rules: ', e); if (m) setMsg($('app-error'), m); });
  }
  function deleteRule(r) {
    if (!window.confirm('Delete rule "' + r.name + '"?')) return;
    api('DELETE', '/api/rules/' + encodeURIComponent(String(r.id))).then(function (res) {
      if (!res.ok) return errText(res).then(function (m) { throw new Error(m); });
      loadRules();
    }).catch(function (e) { var m = failMsg('Delete failed: ', e); if (m) setMsg($('app-error'), m); });
  }
  function submitRule(ev) {
    ev.preventDefault();
    var name = $('r-name').value.trim(), pat = $('r-pattern').value;
    if (charLen(name) < 1 || charLen(name) > NAME_MAX) { setMsg($('r-error'), 'Name must be 1–' + NAME_MAX + ' characters.'); return; }
    if (!pat.trim()) { setMsg($('r-error'), 'Enter a pattern.'); return; }
    setMsg($('r-error'), ''); $('r-go').disabled = true;
    api('POST', '/api/rules', { name: name, mode: modeOf('r-mode'), pattern: pat, categories: checkedVals($('r-cats')), enabled: $('r-enabled').checked })
      .then(function (r) { return r.status === 201 || r.ok ? r.json() : errText(r).then(function (m) { throw new Error(m); }); })
      .then(function () { $('rule-form').reset(); $('r-hint').textContent = RULE_HINTS.simple; loadRules(); })
      .catch(function (e) { var m = failMsg('', e); if (m !== null) setMsg($('r-error'), m); })
      .then(function () { $('r-go').disabled = false; });
  }

  /* alerts */
  function loadAlerts() {
    api('GET', '/api/alerts?limit=' + ALERT_LIMIT + ($('a-all').checked ? '&all=1' : '')).then(jsonOrThrow).then(function (res) {
      var list = res && Array.isArray(res.alerts) ? res.alerts : null;
      if (!list) throw new Error('Unexpected response from server');
      var body = $('a-body'); clear(body);
      $('a-count').textContent = list.length ? '(' + list.length + ')' : '';
      show($('a-table'), list.length > 0); show($('a-empty'), list.length === 0);
      list.forEach(function (a) {
        var tr = el('tr', 'hook');
        tr.appendChild(el('td', null, fmtTime(a.matched_at)));
        tr.appendChild(el('td', null, a.rule_name));
        tr.appendChild(el('td', null, MODES[a.mode] || a.mode));
        var tc = el('td'); tc.appendChild(catPill(a.category)); tr.appendChild(tc);
        tr.appendChild(el('td', null, hookName(a.webhook_id)));
        var te = el('td'), link = el('a', null, a.rule_name + ' @ ' + fmtTime(a.matched_at));
        link.href = '#event/' + encodeURIComponent(a.event_id) + '?alert=' + encodeURIComponent(a.id);
        te.appendChild(link); tr.appendChild(te); body.appendChild(tr);
      });
    }).catch(function (e) { var m = failMsg('Could not load alerts: ', e); if (m) setMsg($('app-error'), m); });
  }

  /* ---------- boot ---------- */
  function boot() {
    $('login-form').addEventListener('submit', submitLogin);
    $('btn-create').addEventListener('click', openCreate);
    $('btn-refresh').addEventListener('click', function () { loadHooks().then(route); });
    window.addEventListener('hashchange', function () { if (!$('view-app').hidden) route(); });
    // Clicking the current page's link fires no hashchange, so reload it like Refresh does.
    $('nav').addEventListener('click', function (e) { if (e.target.getAttribute('href') === location.hash) loadHooks().then(route); });
    fillCats($('s-cats'), renderSearchHooks); fillCats($('r-cats'));
    $('search-form').addEventListener('submit', submitSearch); $('rule-form').addEventListener('submit', submitRule);
    $('a-all').addEventListener('change', loadAlerts);
    ['s', 'r'].forEach(function (p) { var h = p === 's' ? HINTS : RULE_HINTS, f = function () { $(p + '-hint').textContent = h[modeOf(p + '-mode')]; }; Array.prototype.forEach.call(document.getElementsByName(p + '-mode'), function (i) { i.addEventListener('change', f); }); f(); });

    $('btn-logout').addEventListener('click', logout);
    $('create-form').addEventListener('submit', submitCreate);
    $('create-cancel').addEventListener('click', closeCreate);
    $('created-copy').addEventListener('click', function () { copyText($('created-url').value, $('created-copy')); });
    $('created-dismiss').addEventListener('click', function () { $('created-url').value = ''; show($('created-box'), false); });
    // Probe for an existing session; 401 routes to login via api().
    api('GET', '/api/webhooks').then(function (r) {
      if (r.ok) showApp(); else showLogin('');
    }).catch(function (e) { if (!e || e.message !== 'handled') showLogin('Cannot reach server.'); });
  }

  function start() {
    var mock = /(^|[?&])mock=1(&|$)/.test(location.search);
    if (!mock) { boot(); return; }
    var s = document.createElement('script');
    s.src = '/mock.js';
    s.addEventListener('load', function () { $('mock-banner').hidden = false; boot(); });
    s.addEventListener('error', function () { showLogin('mock.js failed to load'); });
    document.head.appendChild(s);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
