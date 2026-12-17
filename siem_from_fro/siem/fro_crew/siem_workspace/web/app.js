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
      if (r.status === 503) r.clone().json().catch(function () { return null; }).then(function (j) { // D62 not_configured, D71 token_index_unavailable: not a DB outage
        if (!j || (j.error !== 'not_configured' && j.error !== 'token_index_unavailable')) setMsg($('app-error'), 'Database unavailable (db_unavailable). The server cannot reach MongoDB; retry shortly.');
      });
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
      try { var j = JSON.parse(t); if (j && (j.message || j.detail)) return String(j.message || j.detail); } catch (e) { /* not JSON */ }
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
  /* ---------- house modal: no browser confirm/prompt/alert dialogs, D40 ---------- */
  var modal = { done: null, ask: null, back: null };
  function uiOpen(o, ask) {
    if (modal.done) return Promise.resolve(ask ? null : false); // one dialog at a time: a second call cancels itself
    modal.ask = ask; modal.back = document.activeElement;
    $('ui-title').textContent = o.title; setMsg($('ui-body'), o.body); setMsg($('ui-error'), '');
    $('ui-label').textContent = ask ? ask.label : ''; show($('ui-label'), !!ask); show($('ui-input'), !!ask); $('ui-input').value = '';
    $('ui-ok').textContent = o.ok || 'OK'; $('ui-ok').className = 'btn ' + (o.danger ? 'danger' : 'primary');
    $('ui-dialog').showModal();
    (o.danger ? $('ui-cancel') : ask ? $('ui-input') : $('ui-ok')).focus();
    return new Promise(function (res) { modal.done = res; });
  }
  function uiClose(v) {
    var res = modal.done; if (!res) return;
    modal.done = null; $('ui-dialog').close();
    if (modal.back && modal.back.isConnected) modal.back.focus();
    res(v);
  }
  function uiCancel() { uiClose(modal.ask ? null : false); }
  function uiSubmit(ev) {
    ev.preventDefault();
    var a = modal.ask; if (!a) { uiClose(true); return; }
    var v = $('ui-input').value.trim(), n = charLen(v);
    var err = n < 1 || n > a.max ? 'Must be 1–' + a.max + ' characters.' : a.validate ? a.validate(v) : '';
    if (err) { setMsg($('ui-error'), err); $('ui-input').focus(); return; }
    uiClose(v);
  }
  var ui = {
    confirm: function (o) { return uiOpen(o, null); },
    ask: function (o) { return uiOpen(o, o); }
  };

  function showLogin(msg) {
    show($('view-app'), false); show($('view-login'), true);
    $('created-box').hidden = true;
    state.hooks = []; state.open = Object.create(null); clear($('hooks-body')); resetSearch();
    $('login-key').value = '';
    setMsg($('login-error'), msg || '');
    $('login-key').focus();
  }
  function showApp() {
    show($('view-login'), false); show($('view-app'), true);
    loadPolicy(); loadNotify(); loadHooks().then(route); // loadNotify sets the default-recipient hints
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
      if (h.token_source === 'user') { var cu = el('span', 'tag', 'custom'); cu.title = 'URI supplied by you at creation (not generated)'; tdName.appendChild(cu); }
      if (h.description) tdName.appendChild(el('div', 'desc', h.description));
      tr.appendChild(tdName);

      var tdCat = el('td'); var cat = String(h.category);
      tdCat.appendChild(el('span', 'pill ' + (CATEGORIES[cat] ? cat : 'misc'), CATEGORIES[cat] || cat)); tr.appendChild(tdCat);

      var ws = h.transport === 'websocket', tdTr = el('td'); tdTr.appendChild(el('span', 'pill ' + (ws ? 'ws' : 'post'), ws ? 'WebSocket' : 'POST')); tr.appendChild(tdTr);
      var tdAl = el('td'); tdAl.appendChild(el('span', 'pill ' + (h.alert_on_hit ? 'on' : 'off'), h.alert_on_hit ? 'yes' : 'no')); tr.appendChild(tdAl);
      tr.appendChild(emailCell(h));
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
      var ed = btn('btn small', 'Edit', function () { openCreate(h); });
      tdAct.appendChild(ev); tdAct.appendChild(ed); tdAct.appendChild(del); tr.appendChild(tdAct);
      body.appendChild(tr);

      if (state.open[id]) body.appendChild(eventsRow(id, h.name));
    });
  }

  function deleteHook(h) {
    ui.confirm({ title: 'Delete webhook', body: 'Delete webhook "' + h.name + '"?\nThe URL stops accepting events immediately.', ok: 'Delete', danger: true }).then(function (yes) {
      if (!yes) return;
      api('DELETE', '/api/webhooks/' + encodeURIComponent(String(h.id))).then(function (r) {
        if (r.status === 204 || r.ok) { delete state.open[String(h.id)]; return loadHooks(); }
        return errText(r).then(function (m) { setMsg($('app-error'), 'Delete failed: ' + m); });
      }).catch(function (e) { if (!e || e.message !== 'handled') setMsg($('app-error'), 'Delete failed: network error'); });
    });
  }

  /* ---------- events panel ---------- */
  function toggleEvents(id) {
    if (state.open[id]) delete state.open[id]; else state.open[id] = true;
    renderHooks();
  }
  function eventsRow(id, name) {
    var tr = el('tr', 'events-row'); var td = el('td'); td.colSpan = 8;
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

  /* D71 custom token: the same rules as token_from_uri + token_validate_custom (server/src/token.c). */
  var TOKEN_LEN = 43, TOKEN_MIN_DISTINCT = 16, TOKEN_LAST = 'AEIMQUYcgkosw048';
  var TOKEN_WHY = {
    format: 'Not a webhook URI or token. Paste https://<host>/hook/<token>, wss://<host>/hook/<token>, or the 43-character token itself (letters, digits, - and _).',
    encoding: 'The token is not a canonical 32-byte value: its last character must be one of ' + TOKEN_LAST + '. Generate one with the command below.',
    weak: 'The token is too weak: it needs at least ' + TOKEN_MIN_DISTINCT + ' different characters. Generate a random one with the command below.',
    taken: 'That token is already used by another webhook. Use a different one.'
  };
  /* bare token, or https:// / wss:// + authority + exactly "/hook/" + token (no query, fragment or extra path) */
  function tokenFromUri(s) {
    var scheme = s.slice(0, 8) === 'https://' ? 'https' : s.slice(0, 6) === 'wss://' ? 'wss' : '', t = s;
    if (scheme) {
      t = s.slice(scheme === 'https' ? 8 : 6);
      var sl = t.indexOf('/'); if (sl <= 0) return null;
      if (!/^[\x21-\x7e]+$/.test(t.slice(0, sl)) || /[?#]/.test(t.slice(0, sl))) return null;
      t = t.slice(sl); if (t.slice(0, 6) !== '/hook/') return null;
      t = t.slice(6);
    }
    if (!t.length || /[\/?#]/.test(t)) return null;
    return { token: t, scheme: scheme };
  }
  function tokenWhy(t) { // null when ok, else 'format' | 'encoding' | 'weak'
    if (t.length !== TOKEN_LEN || !/^[A-Za-z0-9_-]+$/.test(t)) return 'format';
    if (TOKEN_LAST.indexOf(t.charAt(TOKEN_LEN - 1)) < 0) return 'encoding';
    var seen = Object.create(null), n = 0;
    for (var i = 0; i < t.length; i++) if (!seen[t[i]]) { seen[t[i]] = 1; n++; }
    return n < TOKEN_MIN_DISTINCT ? 'weak' : null;
  }
  /* '' when blank, null (message shown) when bad, else the token */
  function tokenField() {
    var raw = $('f-token').value.trim(); setMsg($('e-token'), '');
    if (!raw) return '';
    var u = tokenFromUri(raw), why = u ? tokenWhy(u.token) : 'format';
    if (why) { setMsg($('e-token'), TOKEN_WHY[why]); return null; }
    var tr = $('f-transport').value === 'websocket' ? 'wss' : 'https';
    if (u.scheme && u.scheme !== tr) { setMsg($('e-token'), 'This is a ' + u.scheme + ':// URI but the transport is ' + (tr === 'wss' ? 'WebSocket (wss://)' : 'POST (https://)') + '. Pick the matching transport, or paste only the token.'); return null; }
    return u.token;
  }
  function createErr(r) { // D71 400 bad_token {reason} / 409 token_taken / 503 token_index_unavailable; else as before
    return r.text().then(function (t) {
      var j = null; try { j = JSON.parse(t); } catch (e) { /* not JSON */ }
      if (j && j.error === 'bad_token') { var w = ['format', 'encoding', 'weak'].indexOf(j.reason) >= 0 ? j.reason : 'format'; setMsg($('e-token'), TOKEN_WHY[w]); return 'The server rejected the custom URI.'; }
      if (j && j.error === 'token_taken') { setMsg($('e-token'), TOKEN_WHY.taken); return 'The custom URI is already in use.'; }
      if (j && j.error === 'token_index_unavailable') return 'Custom URIs are unavailable: the server cannot guarantee uniqueness right now.';
      if (j && (j.message || j.detail)) return String(j.message || j.detail);
      return 'Request failed (' + r.status + ')';
    }, function () { return 'Request failed (' + r.status + ')'; });
  }
  /* ---------- create form ---------- */
  var editing = null; // webhook being edited (PATCH), null when creating
  function openCreate(h) {
    editing = h && h.id ? h : null;
    $('create-form').reset(); ['e-name', 'e-desc', 'e-email', 'e-token', 'create-error'].forEach(function (i) { setMsg($(i), ''); });
    $('create-submit').disabled = false;
    $('create-title').textContent = editing ? 'Edit webhook' : 'Create webhook';
    $('create-submit').textContent = editing ? 'Save changes' : 'Create';
    ['f-name', 'f-cat', 'f-transport'].forEach(function (i) { $(i).disabled = !!editing; }); // immutable after creation
    show($('token-box'), !editing); $('f-token').disabled = !!editing; // D71: a custom URI only at creation
    if (editing) {
      $('f-name').value = String(h.name); $('f-desc').value = String(h.description || '');
      if (CATEGORIES[h.category]) $('f-cat').value = h.category;
      $('f-transport').value = h.transport === 'websocket' ? 'websocket' : 'post';
      $('f-alert').checked = !!h.alert_on_hit; $('f-email').checked = !!h.email_on_alert; $('f-email-to').value = String(h.email_to || '');
    }
    var d = $('create-dialog');
    if (typeof d.showModal === 'function') d.showModal(); else d.setAttribute('open', '');
    $(editing ? 'f-desc' : 'f-name').focus();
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
    if (!editing && !CATEGORIES[cat]) { setMsg($('create-error'), 'Choose a valid category.'); ok = false; }
    var to = emailField('f-email-to'); setMsg($('e-email'), to === null ? EMAIL_BAD : ''); if (to === null) ok = false;
    var tok = editing ? '' : tokenField(); if (tok === null) ok = false;
    if (!ok) return null;
    var mail = { alert_on_hit: $('f-alert').checked, email_on_alert: $('f-email').checked };
    if (editing) return Object.assign({ description: desc.trim(), email_to: to }, mail); // email_to '' clears the recipient
    var p = Object.assign({ name: name, description: desc.trim(), category: cat, transport: $('f-transport').value === 'websocket' ? 'websocket' : 'post' }, mail);
    if (to) p.email_to = to;
    if (tok) p.token = tok; // blank: the server generates one (today's behaviour)
    return p;
  }
  function submitCreate(ev) {
    ev.preventDefault();
    var payload = validateCreate(); if (!payload) return;
    setMsg($('create-error'), ''); $('create-submit').disabled = true;
    if (editing) { saveHook(editing, payload); return; }
    api('POST', '/api/webhooks', payload).then(function (r) {
      if (r.status !== 201 && !r.ok) return createErr(r).then(function (m) { throw new Error(m); });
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

  function saveHook(h, payload) {
    api('PATCH', '/api/webhooks/' + encodeURIComponent(String(h.id)), payload).then(jsonOrThrow).then(function () {
      closeCreate(); return loadHooks();
    }).catch(function (e) {
      if (e && e.message === 'handled') { closeCreate(); return; }
      setMsg($('create-error'), 'Could not save webhook: ' + (e && e.message ? e.message : 'network error'));
    }).then(function () { $('create-submit').disabled = false; });
  }
  function emailCell(o) { // D62: rules and webhooks
    var td = el('td');
    td.appendChild(el('span', 'pill ' + (o.email_on_alert ? 'on' : 'off'), o.email_on_alert ? 'yes' : 'no'));
    if (o.email_on_alert) td.appendChild(el('div', 'muted', o.email_to ? String(o.email_to) : 'default recipient'));
    return td;
  }

  /* ---------- D62/D65 email notifications ---------- */
  var notifyDefault = '', EMAIL_BAD = 'Enter one email address like name@example.com (no spaces, commas or display names).';
  function emailOk(s) { // client-side sanity check only; the server is authoritative
    return s.length <= 254 && /^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(s);
  }
  function emailField(id) { var v = $(id).value.trim(); return v === '' || emailOk(v) ? v : null; } // null = invalid
  function emailHints() {
    var ph = notifyDefault ? 'Default: ' + notifyDefault : 'Default recipient';
    ['f-email-to', 'r-email-to', 'n-to'].forEach(function (i) { $(i).placeholder = ph; });
    ['f-email-hint', 'r-email-hint'].forEach(function (i) { $(i).textContent = 'Leave empty to use the default recipient' + (notifyDefault ? ' (' + notifyDefault + ').' : '.'); });
  }
  function loadNotify() {
    return api('GET', '/api/notify/status').then(jsonOrThrow).then(function (s) {
      if (!isObj(s)) throw new Error('Unexpected response from server');
      notifyDefault = typeof s.default_to === 'string' ? s.default_to : ''; emailHints();
      renderNotify(s); setMsg($('n-load'), '');
    }).catch(function (e) { var m = failMsg('Could not load email status: ', e); if (m) setMsg($('n-load'), m); });
  }
  function renderNotify(s) {
    var dl = $('n-status'), num = function (v) { return typeof v === 'number' && isFinite(v) ? String(v) : '—'; }; clear(dl);
    var secs = typeof s.throttle_ms === 'number' && isFinite(s.throttle_ms) ? String(s.throttle_ms / 1000) : '—';
    $('n-state').textContent = '(' + (!s.configured ? 'not configured' : s.enabled ? 'enabled' : 'disabled') + (s.cap_reached ? ', daily cap reached' : '') + ')';
    [['Status', s.configured ? (s.enabled ? 'Configured, enabled' : 'Configured, disabled') : 'Not configured'],
     ['Default recipient', s.default_to || '—'], ['From', s.from || '—'],
     ['Emails', 'At most one per alert type every ' + secs + ' s'],
     ['Sent today', num(s.sent_last_day) + ' / ' + num(s.max_per_day) + ' (rolling 24 h)'],
     ['Pending alerts', num(s.pending)],
     ['Last sent', s.last_sent_at ? fmtTime(s.last_sent_at) : 'never'], ['Last error', s.last_error ? String(s.last_error) : 'none']
    ].forEach(function (x) { dl.appendChild(el('dt', null, x[0])); dl.appendChild(el('dd', x[0] === 'Last error' && s.last_error ? 'error' : null, String(x[1]))); });
    setMsg($('n-cap'), s.cap_reached ? 'Daily email cap reached (' + num(s.sent_last_day) + ' / ' + num(s.max_per_day) + '). New alerts stay pending and are emailed once the rolling 24-hour count drops below the cap.' : '');
  }
  var NOTIFY_ERR = { 400: 'Not sent: the address was rejected. ', 429: 'Not sent: test emails are limited to one every 10 seconds. Wait and try again. ',
    502: 'Not sent: the mail server refused or failed. ', 503: 'Not sent: email is not configured on the server. ' };
  function sendTest(ev) {
    ev.preventDefault();
    var b = $('n-test'), to = emailField('n-to'), msg = $('n-msg');
    if (b.disabled) return;
    if (to === null) { msg.className = 'error'; setMsg(msg, EMAIL_BAD); $('n-to').focus(); return; }
    b.disabled = true; msg.className = 'muted'; setMsg(msg, 'Sending test email…');
    api('POST', '/api/notify/test', to ? { to: to } : {}).then(function (r) {
      return r.text().then(function (t) { var j = null; try { j = JSON.parse(t); } catch (e) { j = null; } return { s: r.status, j: isObj(j) ? j : {} }; });
    }).then(function (x) {
      var ok = x.s === 200 && x.j.ok === true, why = String(x.j.detail || x.j.message || '');
      msg.className = ok ? 'ok' : 'error';
      setMsg(msg, ok ? 'Test email sent to ' + String(x.j.to || to || notifyDefault || 'the default recipient') + '.'
        : (NOTIFY_ERR[x.s] || 'Not sent: request failed (' + x.s + '). ') + why);
      loadNotify();
    }).catch(function (e) { var m = failMsg('Not sent: ', e); if (m) { msg.className = 'error'; setMsg(msg, m); } })
      .then(function () { b.disabled = false; });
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
    try { window.localStorage.removeItem(RECENT_KEY); } catch (e) { /* storage disabled */ }
    api('POST', '/api/logout').catch(function () { /* ignore */ }).then(function () { showLogin(''); });
  }

  /* ---------- pages (webhooks | search | rules | alerts) ---------- */
  var PAGES = ['hooks', 'search', 'rules', 'alerts', 'archive'];
  var HINTS = {
    simple: 'Terms joined by AND / OR (space = AND, AND binds tighter). "quoted phrase"; ? = any byte; {41 41 ?? 42} = hex bytes. Case-sensitive. Blank = all data.',
    nosql: 'MongoDB filter on the event, e.g. {"body.user":"root"}. Operators like $where are rejected.'
  };
  var RULE_HINTS = {
    basic: 'Each string is text such as cmd.exe (? = any byte, \\? = literal ?) or hex bytes in braces such as { 41 41 ?? 42 } (?? = any byte). ' +
      'Case-sensitive. Fires when ANY "present" string matches and NONE of the "NOT" strings do.',
    nosql: 'MongoDB filter, e.g. {"body.user":"root"}. Checked by a periodic sweep, not instantly.'
  };
  var MODES = { basic: 'Basic', simple: 'Text', hex: 'Hex', nosql: 'NoSQL', hit: 'Hit' }, TERM_MAX = 16;
  var pages = { cur: 'hooks' };

  /* hash routes: #webhooks #search #rules #alerts #archive #event/<24hex>[?alert=<24hex>]
     D66 (email deep links): #alert/<24hex>, #alerts/rule/<24hex>, #alerts/hit/<24hex>. A bad id falls back to #alerts. */
  var linked = null, routeSeq = 0; // linked: {id, a, closed, done} for #alert/<id>
  /* M15 D70: #tree/<24hex> opens the process tree modal over the current view. ptBg is the hash we came from (set when
     the tree hash was pushed in-app); closing goes back to it without re-rendering it. A direct load (reload, email
     link) has no view beneath, so it shows the webhooks page, and closing lands on #event/<id>. */
  var ptBg = null, ptSkip = null, lastHash = null, routed = false;
  function treeRoute(id) {
    var PT = window.SIEMProcTree;
    if (!PT || !window.SIEMSchemas) { history.replaceState(null, '', '#event/' + id); route(); return; }
    if (PT.isOpen() && PT.current() === id) return;
    if (!PT.isOpen()) {
      ptBg = lastHash !== null && !/^tree\//.test(lastHash) && routed ? lastHash : null;
      if (!routed) { routed = true; showPage('hooks'); }
    }
    PT.open(id, { onClose: function () {
      if (ptBg !== null) { ptSkip = ptBg; ptBg = null; history.back(); return; }
      history.replaceState(null, '', '#event/' + id); route();
    } });
  }
  /* OS badge (any detected row) and "Process tree" button (endpoint exec/activity lines whose schema has a process model) */
  var OS_NAME = { linux: 'Linux', windows: 'Windows', macos: 'macOS' };
  function treeBits(cell, e, cat) {
    var SC = window.SIEMSchemas, s = SC ? SC.forEvent(e) : null;
    if (!s) return;
    var b = el('span', 'os-badge', OS_NAME[s.os] || String(s.os)); b.title = s.label + ' log (schema ' + s.id + ')'; cell.appendChild(b);
    if (cat !== 'endpoint' || !SC.treeable(s, e.body) || !/^[0-9a-f]{24}$/.test(String(e.id))) return;
    cell.appendChild(btn('btn small ghost pt-open', 'Process tree', function () { location.hash = '#tree/' + e.id; }));
  }
  function anyTreeSchema() { var SC = window.SIEMSchemas; return !!SC && SC.list().some(function (s) { return s.enabled && SC.hasProcess(s); }); }
  function route() {
    var h = location.hash.slice(1), seq, m = /^tree\/([0-9a-f]{24})$/.exec(h);
    if (m) { treeRoute(m[1]); return; }
    var PT = window.SIEMProcTree;
    if (ptSkip !== null && h === ptSkip) { ptSkip = null; if (PT && PT.isOpen()) PT.close(true); routed = true; return; } // closed the modal: the view beneath is already there
    ptSkip = null;
    if (PT && PT.isOpen()) PT.close(true); // a link inside the modal (e.g. #event/<id>) leaves it
    routed = true; seq = ++routeSeq; m = /^event\/([0-9a-f]{24})(?:\?alert=([0-9a-f]{24}))?$/.exec(h);
    if (m) { linked = null; showPage('search'); drill(h, m[1], m[2]); return; }
    if ((m = /^alert\/([0-9a-f]{24})$/.exec(h))) { openLinked(m[1], seq); return; }
    linked = null;
    if ((m = /^alerts\/(rule|hit)\/([0-9a-f]{24})$/.exec(h))) {
      if (!aFilter || aFilter.kind !== m[1] || aFilter.id !== m[2]) aFilter = { kind: m[1], id: m[2], name: '', hash: true };
      showPage('alerts'); return;
    }
    if (/^alerts?\//.test(h)) { history.replaceState(null, '', '#alerts'); h = 'alerts'; }
    if (h === 'alerts' && aFilter && aFilter.hash) aFilter = null;
    showPage(PAGES.indexOf(h) > 0 ? h : 'hooks');
  }
  function openLinked(id, seq) {
    api('GET', '/api/alerts/' + id).then(function (r) { return r.status === 404 ? null : jsonOrThrow(r); }).then(function (a) {
      if (seq !== routeSeq) return; // a newer route won
      if (a === null) {
        linked = null; showPage('alerts');
        setMsg($('app-error'), 'Alert not found: it may have been deleted, or expired ' + (retentionDays ? retentionDays + (retentionDays === 1 ? ' day ' : ' days ') : '') + 'after it was closed.');
        return;
      }
      if (!isObj(a) || String(a.id) !== id) throw new Error('Unexpected response from server');
      linked = { id: id, a: a, closed: a.status === 'closed' || isObj(a.closure), done: false };
      if (aFilter && aFilter.hash) aFilter = null;
      showPage(linked.closed ? 'archive' : 'alerts');
    }).catch(function (e) {
      if (seq !== routeSeq) return;
      var m = failMsg('Could not load the linked alert: ', e); if (m === null) return;
      linked = null; showPage('alerts'); setMsg($('app-error'), m);
    });
  }
  /* Highlight the linked alert's row in list `pre` ('a' | 'ar'), or pin it in a "Linked alert" card when the list lacks it. */
  function markLinked(pre, rowFn) {
    var card = $(pre + '-linked'), lb = $(pre + '-linked-body'), want = linked && linked.closed === (pre === 'ar');
    clear(lb); show(card, false);
    if (!want) return;
    var tr = $(pre + '-body').querySelector('tr[data-id="' + linked.id + '"]'), t; // id is 24 hex: safe in a selector
    if (!tr) {
      tr = rowFn(linked.a); lb.appendChild(tr); show(card, true);
      var note = $(pre + '-linked-note'); note.textContent = emailNote(linked.a); show(note, !!note.textContent);
    }
    tr.classList.add('linked');
    if (linked.done) return; // focus and scroll once, not on every reload
    linked.done = true; t = card.hidden ? tr : card; t.tabIndex = -1;
    t.scrollIntoView({ block: 'center' }); t.focus({ preventScroll: true });
  }
  function emailNote(a) { // email_at is ISO text; attempts/error appear only when set (D66)
    var p = [], t = typeof a.email_at === 'string' ? Date.parse(a.email_at) : NaN, n = Number(a.email_attempts);
    if (!isNaN(t)) p.push('Email sent ' + fmtTime(t) + '.');
    else if (n > 0) p.push('Email attempts: ' + n + '.');
    if (a.email_err) p.push('Last email error: ' + clip(a.email_err));
    return p.join(' ');
  }

  function showPage(name) {
    pages.cur = name;
    PAGES.forEach(function (p) { show($('page-' + p), p === name); });
    Array.prototype.forEach.call($('nav').children, function (b) { b.classList.toggle('active', b.dataset.page === name); });
    show($('btn-create'), name === 'hooks');
    document.body.classList.toggle('wide', name === 'search');
    setMsg($('app-error'), '');
    if (name === 'hooks') renderHooks();
    else if (name === 'search') enterSearch();
    else if (name === 'rules') loadRules();
    else if (name === 'archive') loadArchive();
    else { loadAlerts(); loadNotify(); }
  }
  function failMsg(prefix, e) { return e && e.message === 'handled' ? null : prefix + (e && e.message ? e.message : 'network error'); }
  function hookById(id) { for (var i = 0; i < state.hooks.length; i++) if (state.hooks[i].id === id) return state.hooks[i]; return null; }
  function hookName(id) { var h = hookById(id); return h ? h.name : String(id || '—'); }
  function catPill(c) { c = String(c || 'misc'); return el('span', 'pill ' + (CATEGORIES[c] ? c : 'misc'), CATEGORIES[c] || c); }
  function checkedVals(box) { return Array.prototype.filter.call(box.querySelectorAll('input'), function (i) { return i.checked; }).map(function (i) { return i.value; }); }
  function modeOf(name) { return document.querySelector('input[name="' + name + '"]:checked').value; }
  function jsonOrThrow(r) { return r.ok ? r.json() : errText(r).then(function (m) { throw new Error(m); }); }
  function btn(cls, text, fn) { var b = el('button', cls, text); b.type = 'button'; if (fn) b.addEventListener('click', fn); return b; }

  /* ---------- search workspace ---------- */
  var REL = [[300000, 'Last 5 minutes'], [1200000, 'Last 20 minutes'], [3600000, 'Last 1 hour'], [14400000, 'Last 4 hours'],
    [43200000, 'Last 12 hours'], [86400000, 'Last 24 hours'], [604800000, 'Last 7 days'], [2592000000, 'Last 30 days']];
  var REL_MIN = 60000, REL_MAX = 31536000000, Q_MAX = 4096, PAGE = 50, BUCKETS = 100, RECENT_KEY = 'siem.recent', RECENT_MAX = 20,
    WH_REQ_MAX = 100, WH_SAVE_MAX = 64, KEYS_MAX = 200, DEPTH_MAX = 32, PREVIEW_LINES = 6, PREVIEW_CHARS = 300;
  var EXAMPLES = [
    { mode: 'simple', q: '', note: 'Blank query: every log entry in the selected logs' },
    { mode: 'simple', q: 'error OR failed', note: 'Either term (space = AND)' },
    { mode: 'simple', q: '"login failed" admin', note: 'Exact phrase and a term' },
    { mode: 'simple', q: '{4d 5a ?? 00}', note: 'Hex bytes, ?? = any byte' },
    { mode: 'nosql', q: '{"body.action":"deny"}', note: 'Field equals value' },
    { mode: 'nosql', q: '{"body.status":{"$gte":500}}', note: 'Numeric comparison' },
    { mode: 'nosql', q: '{"src_ip":{"$in":["10.0.0.5","10.0.0.6"]}}', note: 'Any of several values' }
  ];
  var S = {
    sel: Object.create(null), exp: Object.create(null), mode: 'simple', sort: 'desc',
    range: { type: 'relative', ms: 1200000 }, sub: 'recent', seq: 0, homeSeq: 0,
    req: null, rows: [], next: null, open: Object.create(null), hidden: Object.create(null), keys: [],
    hist: null, tlHidden: false, drill: false, calM: null, calA: null, calB: null
  };

  function pad(n, w) { n = String(n); while (n.length < (w || 2)) n = '0' + n; return n; }
  function fmtLocal(ms, withMs) {
    var d = new Date(ms); if (isNaN(d.getTime())) return '—';
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' +
      pad(d.getMinutes()) + ':' + pad(d.getSeconds()) + (withMs ? '.' + pad(d.getMilliseconds(), 3) : '');
  }
  function dayStr(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function fmtDur(ms) {
    var u = [[86400000, 'd'], [3600000, 'h'], [60000, 'm'], [1000, 's']], out = [];
    for (var i = 0; i < u.length && out.length < 2; i++) { var n = Math.floor(ms / u[i][0]); if (n) { out.push(n + u[i][1]); ms -= n * u[i][0]; } }
    return out.length ? out.join(' ') : ms + 'ms';
  }
  function tzName(ms) { // abbreviation in effect at ms (default now): an October time is EDT even when read in December
    try { var p = new Date(ms === undefined ? Date.now() : ms).toLocaleTimeString('en-US', { timeZoneName: 'short' }).split(' '); return p[p.length - 1]; } catch (e) { return 'local'; }
  }
  /* Strict local "YYYY-MM-DD hh:mm[:ss]"; rejects roll-overs like 02-31. */
  function parseLocal(s) {
    var m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(String(s).trim());
    if (!m) return null;
    var v = m.slice(1).map(function (x) { return x === undefined ? 0 : parseInt(x, 10); });
    var d = new Date(v[0], v[1] - 1, v[2], v[3], v[4], v[5]);
    if (d.getFullYear() !== v[0] || d.getMonth() !== v[1] - 1 || d.getDate() !== v[2] || d.getHours() !== v[3] || d.getMinutes() !== v[4]) return null;
    return d.getTime();
  }
  function relLabel(ms) { for (var i = 0; i < REL.length; i++) if (REL[i][0] === ms) return REL[i][1]; return 'Last ' + fmtDur(ms); }
  function rangeText(r) { return r.type === 'relative' ? relLabel(r.ms) : fmtLocal(r.from) + ' – ' + fmtLocal(r.to); }
  function resolveRange(r) { var now = Date.now(); return r.type === 'relative' ? { from: now - r.ms, to: now } : { from: r.from, to: r.to }; }
  function validRange(r) {
    if (!r || typeof r !== 'object') return false;
    if (r.type === 'relative') return typeof r.ms === 'number' && r.ms >= REL_MIN && r.ms <= REL_MAX;
    return r.type === 'absolute' && typeof r.from === 'number' && typeof r.to === 'number' && r.from < r.to;
  }
  /* Typed range: "Last 20 minutes", "last 4h", "2026-11-27 08:00:00 – 2026-11-27 09:00:00" (–, - or "to"). */
  function parseTyped(s) {
    s = String(s).trim();
    var m = /^last\s+(\d+)\s*(s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)$/i.exec(s);
    if (m) {
      var mul = { s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2].charAt(0).toLowerCase()], r = { type: 'relative', ms: parseInt(m[1], 10) * mul };
      return validRange(r) ? r : null;
    }
    var p = s.split(/\s+(?:–|—|-|to)\s+/);
    if (p.length !== 2) return null;
    var a = parseLocal(p[0]), b = parseLocal(p[1]), ab = { type: 'absolute', from: a, to: b === null ? null : b + 999 }; // 'to' = end of that second (server is inclusive)
    return a !== null && b !== null && validRange(ab) ? ab : null;
  }

  function hooksIn(c) { return state.hooks.filter(function (h) { return h.category === c; }); }
  function selStats() {
    var cats = 0, logs = 0;
    Object.keys(CATEGORIES).forEach(function (c) { var n = hooksIn(c).filter(function (h) { return S.sel[h.id]; }).length; if (n) cats++; logs += n; });
    return { cats: cats, logs: logs };
  }
  /* Whole log sets go as categories; any partial set means the exact webhook list. */
  function selection() {
    var cats = [], ids = [], full = true;
    Object.keys(CATEGORIES).forEach(function (c) {
      var hs = hooksIn(c), on = hs.filter(function (h) { return S.sel[h.id]; });
      if (!on.length) return;
      cats.push(c); if (on.length < hs.length) full = false;
      on.forEach(function (h) { ids.push(h.id); });
    });
    if (!cats.length) return null;
    return full ? { categories: cats } : { webhooks: ids };
  }
  function applySelection(q) {
    S.sel = Object.create(null);
    if (Array.isArray(q.categories)) q.categories.forEach(function (c) { hooksIn(c).forEach(function (h) { S.sel[h.id] = true; }); });
    if (Array.isArray(q.webhooks)) q.webhooks.forEach(function (id) { if (hookById(id)) S.sel[id] = true; });
  }

  function renderLS() {
    var ul = $('ls-list'), f = $('ls-filter').value.trim().toLowerCase();
    Object.keys(S.sel).forEach(function (id) { if (!hookById(id)) delete S.sel[id]; });
    clear(ul);
    Object.keys(CATEGORIES).forEach(function (c) {
      var hs = hooksIn(c), catHit = !f || CATEGORIES[c].toLowerCase().indexOf(f) >= 0;
      var shown = catHit ? hs : hs.filter(function (h) { return String(h.name).toLowerCase().indexOf(f) >= 0; });
      if (!catHit && !shown.length) return;
      var n = hs.filter(function (h) { return S.sel[h.id]; }).length, open = hs.length > 0 && (S.exp[c] || !catHit);
      var li = el('li', 'ls-cat'), row = el('div', 'ls-row');
      var tw = btn('icon twist', open ? '▾' : '▸', function () { S.exp[c] = !open; renderLS(); });
      tw.setAttribute('aria-expanded', String(open)); tw.setAttribute('aria-label', 'Show logs in ' + CATEGORIES[c]); tw.disabled = !hs.length;
      var lab = el('label', 'check'), cb = el('input'); cb.type = 'checkbox'; cb.dataset.cat = c;
      cb.checked = n > 0 && n === hs.length; cb.indeterminate = n > 0 && n < hs.length; cb.disabled = !hs.length;
      cb.addEventListener('change', function () { hs.forEach(function (h) { if (cb.checked) S.sel[h.id] = true; else delete S.sel[h.id]; }); renderLS(); });
      lab.appendChild(cb); lab.appendChild(document.createTextNode(' ' + CATEGORIES[c]));
      row.appendChild(tw); row.appendChild(lab); row.appendChild(el('span', 'ls-n', hs.length));
      li.appendChild(row);
      if (open) {
        var sub = el('ul', 'ls-sub');
        shown.forEach(function (h) {
          var sl = el('li'), l2 = el('label', 'check'), c2 = el('input'); c2.type = 'checkbox'; c2.dataset.hook = h.id; c2.checked = !!S.sel[h.id];
          c2.addEventListener('change', function () { if (c2.checked) S.sel[h.id] = true; else delete S.sel[h.id]; renderLS(); });
          l2.appendChild(c2); l2.appendChild(document.createTextNode(' ' + h.name)); sl.appendChild(l2); sub.appendChild(sl);
        });
        li.appendChild(sub);
      }
      ul.appendChild(li);
    });
    if (!ul.firstChild) ul.appendChild(el('li', 'muted', 'No matching log sources.'));
    var st = selStats();
    $('ls-count').textContent = st.cats + '/' + Object.keys(CATEGORIES).length + ' log sets (' + st.logs + '/' + state.hooks.length + ' logs) selected';
    $('run').disabled = $('mini-run').disabled = st.logs === 0;
    show($('ls-banner'), st.logs === 0);
    updateMini();
  }
  function updateMini() {
    var st = selStats(), q = $('q').value.trim();
    $('mini-sum').textContent = st.cats + ' log set' + (st.cats === 1 ? '' : 's') + ' (' + st.logs + ' log' + (st.logs === 1 ? '' : 's') + ') selected';
    $('mini-q').textContent = q ? (q.length > 80 ? q.slice(0, 80) + '…' : q) : '(blank query)';
    $('mini-range').textContent = rangeText(S.range);
  }

  /* editor */
  function syncEditor() {
    var lines = $('q').value.split('\n').length, g = [];
    for (var i = 1; i <= lines; i++) g.push(i);
    $('q-gutter').textContent = g.join('\n');
    $('q').rows = Math.min(Math.max(lines, 1), 12);
    updateMini();
  }
  function setMode(m) {
    S.mode = m === 'nosql' ? 'nosql' : 'simple';
    Array.prototype.forEach.call(document.querySelectorAll('.seg-b[data-mode]'), function (b) { b.setAttribute('aria-pressed', String(b.dataset.mode === S.mode)); });
    $('q-hint').textContent = HINTS[S.mode];
  }
  function setSort(s) {
    S.sort = s === 'asc' ? 'asc' : 'desc';
    Array.prototype.forEach.call(document.querySelectorAll('.seg-b[data-sort]'), function (b) { b.setAttribute('aria-pressed', String(b.dataset.sort === S.sort)); });
    $('th-time').setAttribute('aria-sort', S.sort === 'asc' ? 'ascending' : 'descending');
  }

  /* popovers: one open at a time; Escape or an outside click closes */
  var POPS = [['tr-pop', 'tr-input'], ['more-menu', 'more'], ['keys-pop', 'keys-btn']];
  function openPop(id, on) {
    POPS.forEach(function (p) {
      var o = p[0] === id && on;
      if ($(p[0]).hidden === !o) return;
      show($(p[0]), o); $(p[1]).setAttribute('aria-expanded', String(o));
    });
  }
  function popOf(node) { for (var i = 0; i < POPS.length; i++) if ($(POPS[i][0]).contains(node) || $(POPS[i][1]) === node) return POPS[i][0]; return null; }

  /* time range */
  function setRange(r) {
    S.range = r; $('tr-input').value = rangeText(r); $('tr-input').classList.remove('bad');
    Array.prototype.forEach.call($('tr-rel').children, function (b) { b.setAttribute('aria-pressed', String(r.type === 'relative' && +b.dataset.ms === r.ms)); });
    updateMini();
  }
  function typedRange() {
    if ($('tr-input').value === rangeText(S.range)) { $('tr-input').classList.remove('bad'); return true; }
    var r = parseTyped($('tr-input').value);
    if (r) { setRange(r); return true; }
    $('tr-input').classList.add('bad');
    setMsg($('q-error'), 'Time range not understood. Use "Last 20 minutes" or "YYYY-MM-DD hh:mm:ss – YYYY-MM-DD hh:mm:ss".');
    return false;
  }
  function trTab(t) {
    Array.prototype.forEach.call(document.querySelectorAll('#tr-pop .tab'), function (b) { b.setAttribute('aria-selected', String(b.dataset.tt === t)); b.classList.toggle('active', b.dataset.tt === t); });
    show($('tr-rel'), t === 'relative'); show($('tr-range'), t === 'range');
    if (t === 'range') {
      var r = resolveRange(S.range), a = new Date(r.from), b = new Date(r.to);
      S.calA = new Date(a.getFullYear(), a.getMonth(), a.getDate()); S.calB = new Date(b.getFullYear(), b.getMonth(), b.getDate());
      S.calM = new Date(b.getFullYear(), b.getMonth(), 1);
      $('tr-sd').value = dayStr(a); $('tr-st').value = fmtLocal(r.from).slice(11); $('tr-ed').value = dayStr(b); $('tr-et').value = fmtLocal(r.to).slice(11);
      setMsg($('tr-err'), ''); renderCal();
    }
  }
  function renderCal() {
    var cal = $('cal'), m = S.calM, now = new Date(), today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    clear(cal);
    $('cal-title').textContent = m.toLocaleString('en-US', { month: 'long' }) + ' ' + m.getFullYear();
    $('cal-next').disabled = m.getFullYear() * 12 + m.getMonth() >= today.getFullYear() * 12 + today.getMonth();
    ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'].forEach(function (w) { cal.appendChild(el('span', 'cal-wd', w)); });
    for (var i = 0; i < m.getDay(); i++) cal.appendChild(el('span'));
    var days = new Date(m.getFullYear(), m.getMonth() + 1, 0).getDate();
    for (var d = 1; d <= days; d++) {
      var day = new Date(m.getFullYear(), m.getMonth(), d), t = day.getTime();
      var b = btn('cal-d', d); b.dataset.day = dayStr(day); b.disabled = t > today.getTime();
      if (t === today.getTime()) b.classList.add('today');
      if (S.calA && t === S.calA.getTime() || S.calB && t === S.calB.getTime()) b.classList.add('end');
      else if (S.calA && S.calB && t > S.calA.getTime() && t < S.calB.getTime()) b.classList.add('in');
      b.setAttribute('aria-label', dayStr(day));
      b.addEventListener('click', pickDay.bind(null, day));
      cal.appendChild(b);
    }
  }
  function pickDay(day) {
    if (!S.calA || S.calB) { S.calA = day; S.calB = null; $('tr-st').value = '00:00:00'; }
    else if (day < S.calA) { S.calB = S.calA; S.calA = day; }
    else S.calB = day;
    $('tr-sd').value = dayStr(S.calA);
    if (S.calB) { $('tr-ed').value = dayStr(S.calB); $('tr-et').value = '23:59:59'; }
    renderCal();
    var f = $('cal').querySelector('[data-day="' + dayStr(day) + '"]'); if (f) f.focus();
  }
  function applyCal() {
    var a = parseLocal($('tr-sd').value + ' ' + $('tr-st').value), b = parseLocal($('tr-ed').value + ' ' + $('tr-et').value);
    if (a === null || b === null) { setMsg($('tr-err'), 'Use YYYY-MM-DD and hh:mm:ss.'); return; }
    if (a >= b) { setMsg($('tr-err'), 'Start must be before end.'); return; }
    setMsg($('tr-err'), ''); setRange({ type: 'absolute', from: a, to: b + 999 }); openPop('tr-pop', false); $('tr-input').focus();
  }

  /* run / results */
  function showTab(t) {
    ['home', 'data'].forEach(function (x) {
      var b = $('tab-' + x); b.setAttribute('aria-selected', String(x === t)); b.classList.toggle('active', x === t); show($(x), x === t);
    });
    show($('tl-toggle'), t === 'data' && !!S.hist);
    if (t === 'home') renderHome();
  }
  function run() {
    setMsg($('q-error'), '');
    if ((document.activeElement === $('tr-input') || $('tr-input').classList.contains('bad')) && !typedRange()) return;
    var sel = selection(), q = $('q').value.trim();
    if (!sel) { setMsg($('q-error'), 'Select at least one log or log set on the Log Sources panel.'); return; }
    if (sel.webhooks && sel.webhooks.length > WH_REQ_MAX) { setMsg($('q-error'), 'Select at most ' + WH_REQ_MAX + ' individual logs, or whole log sets.'); return; }
    if (charLen(q) > Q_MAX) { setMsg($('q-error'), 'Query must be at most ' + Q_MAX + ' characters.'); return; }
    var r = resolveRange(S.range), body = { mode: S.mode, q: q, sort: S.sort, limit: PAGE, from: r.from, to: r.to };
    Object.keys(sel).forEach(function (k) { body[k] = sel[k]; });
    var seq = ++S.seq, first = {};
    Object.keys(body).forEach(function (k) { first[k] = body[k]; });
    first.histogram = { buckets: BUCKETS };
    S.drill = false; S.req = body; S.rows = []; S.next = null; S.open = Object.create(null); S.hist = null;
    show($('ev-ref'), false); clear($('res-body')); clear($('tl')); show($('tl'), false); show($('more-btn'), false);
    $('d-total').textContent = ''; $('d-range').textContent = fmtLocal(r.from) + ' → ' + fmtLocal(r.to) + ' (' + fmtDur(r.to - r.from) + ')';
    setMsg($('d-msg'), 'Searching…'); showTab('data'); $('run').disabled = $('mini-run').disabled = true;
    api('POST', '/api/search', first).then(jsonOrThrow).then(function (res) {
      if (seq !== S.seq) return;
      if (!res || !Array.isArray(res.events)) throw new Error('Unexpected response from server');
      var tot = typeof res.total === 'number' ? res.total : res.events.length;
      $('d-total').textContent = tot < 0 ? 'Many Log Entries' : (res.total_exact === false ? '≥ ' : '') + tot.toLocaleString('en-US') + ' Log Entr' + (tot === 1 ? 'y' : 'ies');
      S.rows = res.events; S.next = typeof res.next_cursor === 'string' ? res.next_cursor : null;
      S.hist = res.histogram && Array.isArray(res.histogram.counts) ? res.histogram : null;
      renderTL(); renderRows(); show($('tl-toggle'), !!S.hist);
      addRecent({ mode: body.mode, q: q, sort: body.sort, range: S.range, sel: sel });
    }).catch(function (e) {
      if (seq !== S.seq) return;
      setMsg($('d-msg'), ''); var m = failMsg('Search failed: ', e); if (m) setMsg($('q-error'), m);
    }).then(function () { if (seq === S.seq) renderLS(); });
  }
  function loadMore() {
    if (!S.req || !S.next) return;
    var seq = S.seq, body = {};
    Object.keys(S.req).forEach(function (k) { body[k] = S.req[k]; });
    body.cursor = S.next; $('more-btn').disabled = true;
    api('POST', '/api/search', body).then(jsonOrThrow).then(function (res) {
      if (seq !== S.seq) return;
      if (!res || !Array.isArray(res.events)) throw new Error('Unexpected response from server');
      S.rows = S.rows.concat(res.events); S.next = typeof res.next_cursor === 'string' ? res.next_cursor : null; appendRows(res.events);
    }).catch(function (e) { var m = failMsg('Could not load more: ', e); if (m && seq === S.seq) setMsg($('q-error'), m); })
      .then(function () { $('more-btn').disabled = false; });
  }

  function renderTL() {
    var tl = $('tl'), h = S.hist; clear(tl);
    show(tl, !!h && !S.tlHidden);
    $('tl-toggle').textContent = S.tlHidden ? 'Show Timeline' : 'Hide Timeline';
    if (!h) return;
    var max = 0, n = h.counts.length, step = +h.step_ms, from = +h.from;
    h.counts.forEach(function (c) { if (c > max) max = c; });
    var tip = el('div', 'tl-tip'); tip.hidden = true;
    var plot = el('div', 'tl-plot'), bars = el('div', 'tl-bars');
    bars.setAttribute('role', 'group'); bars.setAttribute('aria-label', 'Timeline: click a bar to zoom into it');
    h.counts.forEach(function (c, i) {
      var a = from + i * step, b = a + step, txt = Number(c).toLocaleString('en-US') + ' log entr' + (c === 1 ? 'y' : 'ies') + ' · ' + fmtLocal(a) + ' – ' + fmtLocal(b);
      var bar = btn('tl-bar'), fill = el('span', 'tl-fill');
      fill.style.height = (c > 0 ? Math.max(2, c / Math.max(max, 1) * 100) : 0) + '%';
      bar.appendChild(fill); bar.title = txt; bar.setAttribute('aria-label', txt); bar.tabIndex = i ? -1 : 0;
      var hover = function () { tip.textContent = txt; tip.hidden = false; tip.style.left = Math.min(i / n * 100, 70) + '%'; };
      bar.addEventListener('mouseenter', hover); bar.addEventListener('focus', hover);
      bar.addEventListener('mouseleave', function () { tip.hidden = true; }); bar.addEventListener('blur', function () { tip.hidden = true; });
      bar.addEventListener('click', function () { setRange({ type: 'absolute', from: a, to: i === n - 1 ? S.req.to : b - 1 }); run(); }); // inclusive 'to'; last bar keeps the range end
      bar.addEventListener('keydown', function (e) {
        var k = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0, t = k && bars.children[i + k];
        if (t) { e.preventDefault(); bar.tabIndex = -1; t.tabIndex = 0; t.focus(); }
      });
      bars.appendChild(bar);
    });
    plot.appendChild(el('span', 'tl-y', max.toLocaleString('en-US')));
    plot.appendChild(bars); tl.appendChild(tip); tl.appendChild(plot);
    var axis = el('div', 'tl-x'), span = n * step, long = span > 86400000;
    for (var k = 0; k <= 5; k++) {
      var t = fmtLocal(from + span * k / 5), lab = el('span', null, long ? t.slice(5, 16) : t.slice(11, 16));
      lab.style.left = (k * 20) + '%'; axis.appendChild(lab);
    }
    tl.appendChild(axis);
  }

  function cap(s, lim) { return lim && s.length > PREVIEW_CHARS ? s.slice(0, PREVIEW_CHARS) + '…' : s; }
  /* lim = {n: lines left} renders a capped preview; omitted = full tree */
  function jsonInto(node, v, ind, depth, lim) {
    var txt = function (s) { node.appendChild(document.createTextNode(s)); };
    if (v === null || typeof v === 'boolean') node.appendChild(el('span', 'j-b', String(v)));
    else if (typeof v === 'number') node.appendChild(el('span', 'j-n', String(v)));
    else if (typeof v === 'string') node.appendChild(el('span', 'j-s', cap(JSON.stringify(v), lim)));
    else if (typeof v !== 'object' || depth > DEPTH_MAX) node.appendChild(el('span', 'j-s', cap(JSON.stringify(v) || String(v), lim)));
    else {
      var arr = Array.isArray(v), ks = arr ? null : Object.keys(v), len = arr ? v.length : ks.length, in2 = ind + '  ';
      if (!len) { txt(arr ? '[]' : '{}'); return; }
      txt(arr ? '[\n' : '{\n');
      if (lim && --lim.n <= 0) return;
      for (var i = 0; i < len; i++) {
        txt(in2);
        if (!arr) { node.appendChild(el('span', 'j-k', cap(JSON.stringify(ks[i]), lim))); txt(': '); }
        jsonInto(node, arr ? v[i] : v[ks[i]], in2, depth + 1, lim);
        if (lim && lim.n <= 0) return;
        txt(i < len - 1 ? ',\n' : '\n');
        if (lim && --lim.n <= 0) return;
      }
      txt(ind + (arr ? ']' : '}'));
    }
  }
  function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function entryNode(e, full) {
    var pre = el('pre', 'json');
    if (e.body !== undefined && e.body !== null) {
      var b = e.body;
      if (isObj(b)) { b = Object.create(null); Object.keys(e.body).forEach(function (k) { if (!S.hidden[k]) b[k] = e.body[k]; }); }
      jsonInto(pre, b, '', 0, full ? null : { n: PREVIEW_LINES });
      return pre;
    }
    var raw = e.raw === undefined || e.raw === null ? '' : String(e.raw);
    if (e.raw_encoding === 'base64') { try { raw = rawHex(atob(raw)); } catch (x) { /* keep base64 text */ } }
    pre.className = 'json raw';
    pre.textContent = raw.length > RAW_PREVIEW ? raw.slice(0, RAW_PREVIEW) + '\n… (truncated)' : raw;
    if (e.body_error) pre.appendChild(el('span', 'muted', '\n(body not parsed: ' + e.body_error + ')'));
    return pre;
  }
  function collectKeys() {
    var seen = Object.create(null), out = [];
    S.rows.forEach(function (e) { if (isObj(e.body)) Object.keys(e.body).forEach(function (k) { if (!seen[k] && out.length < KEYS_MAX) { seen[k] = 1; out.push(k); } }); });
    return out.sort();
  }
  function renderKeys() {
    var pop = $('keys-pop'), vis = S.keys.filter(function (k) { return !S.hidden[k]; }).length;
    $('keys-sum').textContent = 'Showing ' + vis + ' of ' + S.keys.length + ' Keys';
    $('keys-btn').disabled = !S.keys.length;
    clear(pop);
    if (!S.keys.length) { pop.appendChild(el('p', 'muted', 'No JSON keys in these rows.')); return; }
    var all = btn('link', 'Show all', function () { S.hidden = Object.create(null); renderRows(); $('keys-pop').querySelector('input').focus(); });
    pop.appendChild(all);
    S.keys.forEach(function (k) {
      var l = el('label', 'check'), c = el('input'); c.type = 'checkbox'; c.checked = !S.hidden[k]; c.dataset.key = k;
      c.addEventListener('change', function () { if (c.checked) delete S.hidden[k]; else S.hidden[k] = true; renderRows(); var f = $('keys-pop').querySelector('input[data-key="' + CSS.escape(k) + '"]'); if (f) f.focus(); });
      l.appendChild(c); l.appendChild(document.createTextNode(' ' + k)); pop.appendChild(l);
    });
  }
  /* rows: collapsed rows hold a capped preview; the full tree is built on first expand */
  function renderRows() { clear($('res-body')); appendRows(S.rows); }
  function appendRows(rows) {
    var body = $('res-body');
    S.keys = collectKeys(); renderKeys();
    rows.forEach(function (e) {
      var id = String(e.id), open = !!S.open[id], tr = el('tr', open ? 'open' : ''), full = open;
      tr.dataset.id = id;
      var ta = el('td', 'act'), x = btn('icon exp', '»', function () {
        if (S.open[id]) delete S.open[id]; else S.open[id] = true;
        if (!full) { full = true; clear(wrap); wrap.appendChild(entryNode(e, true)); }
        tr.classList.toggle('open', !!S.open[id]); x.setAttribute('aria-expanded', String(!!S.open[id]));
      });
      x.setAttribute('aria-expanded', String(open)); x.setAttribute('aria-label', 'Expand or collapse log entry');
      ta.appendChild(x); tr.appendChild(ta);
      tr.appendChild(el('td', 'time', fmtLocal(typeof e.received_at === 'number' ? e.received_at : Date.parse(e.received_at), true)));
      var h = hookById(e.webhook_id), cat = h ? h.category : e.category;
      var ts = el('td', 'src', (CATEGORIES[cat] || cat || '—') + '/' + hookName(e.webhook_id)); treeBits(ts, e, cat); tr.appendChild(ts);
      var te = el('td', 'entry-td'), wrap = el('div', 'entry'); wrap.appendChild(entryNode(e, full)); te.appendChild(wrap); tr.appendChild(te);
      body.appendChild(tr);
    });
    setMsg($('d-msg'), S.rows.length ? '' : 'No log entries match this search.');
    show($('res'), S.rows.length > 0);
    show($('more-btn'), !!S.next && !S.drill);
  }

  /* drill-down: #event/<id>[?alert=<id>] shows that single event in the Data tab */
  function drill(h, eid, aid) {
    var seq = ++S.seq;
    // Responses that land after the hash moved on belong to another view; drop them.
    var live = function () { return seq === S.seq && location.hash.slice(1) === h; };
    S.drill = true; S.req = null; S.rows = []; S.next = null; S.hist = null; S.open = Object.create(null);
    clear($('res-body')); clear($('tl')); show($('tl'), false); show($('more-btn'), false);
    $('d-total').textContent = 'Event ' + eid; $('d-range').textContent = '';
    setMsg($('ev-ref'), aid ? 'Loading alert…' : ''); clear($('ev-iocs')); show($('ev-iocs'), false); setMsg($('d-msg'), 'Loading…');
    showTab('data');
    api('GET', '/api/events/' + eid).then(function (r) {
      if (r.status === 404) throw new Error('Event not found.');
      return jsonOrThrow(r);
    }).then(function (e) {
      if (!live()) return;
      if (!e || typeof e !== 'object') throw new Error('Unexpected response from server');
      S.rows = [e]; S.open[String(e.id)] = true; renderRows();
      $('d-total').textContent = '1 Log Entry';
    }).catch(function (e) { if (live()) { show($('res'), false); setMsg($('d-msg'), failMsg('', e) || ''); } });
    if (!aid) return;
    // Alert reference is looked up by id so a refreshed or shared link shows server data, not hash text.
    api('GET', '/api/alerts?status=all&all=1&limit=500').then(jsonOrThrow).then(function (res) {
      if (!live()) return;
      var a = (res && Array.isArray(res.alerts) ? res.alerts : []).filter(function (x) { return x.id === aid && x.event_id === eid; })[0];
      setMsg($('ev-ref'), a ? 'Alert: rule "' + a.rule_name + '" (' + (MODES[a.mode] || a.mode) + ') matched at ' + fmtTime(a.matched_at) +
        (a.offset !== undefined ? ', offset ' + a.offset : '') + (a.status === 'closed' ? ' — closed (archived)' : '') : 'Alert ' + aid + ' is not among the latest 500 alerts.');
      var ci = a && a.status === 'closed' && isObj(a.closure) && Array.isArray(a.closure.iocs) ? a.closure.iocs : [];
      if (ci.length) { $('ev-iocs').appendChild(iocChips(ci)); show($('ev-iocs'), true); }
    }).catch(function (e) { if (live()) setMsg($('ev-ref'), failMsg('Could not load alert: ', e) || ''); });
  }
  function enterSearch() {
    renderLS(); setMode(S.mode); setSort(S.sort); setRange(S.range);
    $('tr-label').textContent = 'Time Range (' + tzName() + ')'; $('th-time').textContent = 'Event Time (' + tzName() + ')';
    if (S.drill) { S.drill = false; S.seq++; S.rows = []; S.hist = null; setMsg($('ev-ref'), ''); show($('ev-iocs'), false); showTab('home'); }
    else showTab($('data').hidden ? 'home' : 'data');
  }

  /* home: recent / saved / examples */
  function readRecent() {
    try { var v = JSON.parse(window.localStorage.getItem(RECENT_KEY) || '[]'); return Array.isArray(v) ? v.filter(function (x) { return x && typeof x.q === 'string'; }) : []; }
    catch (e) { return []; }
  }
  function addRecent(item) {
    var key = function (x) { return JSON.stringify([x.mode, x.q, x.sort, x.range, x.sel]); }, k = key(item);
    var list = [item].concat(readRecent().filter(function (x) { return key(x) !== k; })).slice(0, RECENT_MAX);
    try { window.localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch (e) { /* storage disabled or full: recent list is a convenience */ }
  }
  function loadQuery(x, andRun) {
    setMode(x.mode); setSort(x.sort || 'desc'); $('q').value = String(x.q || ''); syncEditor();
    if (validRange(x.range)) setRange(x.range);
    var sel = x.sel || x;
    if ((sel.categories && sel.categories.length) || (sel.webhooks && sel.webhooks.length)) { applySelection(sel); renderLS(); }
    if (andRun) run(); else $('q').focus();
  }
  function qItem(x, title, meta, onPick) {
    var li = el('li', 'qi'), b = btn('qi-main', null, onPick);
    if (title) b.appendChild(el('strong', null, title));
    b.appendChild(el('code', null, x.q ? x.q : '(blank query)'));
    b.appendChild(el('span', 'muted', meta));
    li.appendChild(b); return li;
  }
  function selText(x) {
    var c = Array.isArray(x.categories) ? x.categories.length : 0, w = Array.isArray(x.webhooks) ? x.webhooks.length : 0;
    return c ? c + ' log set' + (c === 1 ? '' : 's') : w ? w + ' log' + (w === 1 ? '' : 's') : 'no logs';
  }
  function homeEmpty(title) { $('home-empty-title').textContent = title; show($('home-empty'), true); }
  function renderHome() {
    var ul = $('home-list'), seq = ++S.homeSeq;
    Array.prototype.forEach.call(document.querySelectorAll('.subnav button'), function (b) { b.classList.toggle('active', b.dataset.sub === S.sub); b.setAttribute('aria-current', String(b.dataset.sub === S.sub)); });
    clear(ul); show($('home-empty'), false);
    if (S.sub === 'examples') {
      EXAMPLES.forEach(function (x) { ul.appendChild(qItem(x, null, (x.mode === 'nosql' ? 'NoSQL' : 'Simple') + ' · ' + x.note, function () { loadQuery(x, false); })); });
      return;
    }
    if (S.sub === 'recent') {
      var rec = readRecent();
      if (!rec.length) { homeEmpty('No recent queries yet'); return; }
      rec.forEach(function (x) {
        ul.appendChild(qItem(x, null, (x.mode === 'nosql' ? 'NoSQL' : 'Simple') + ' · ' + (validRange(x.range) ? rangeText(x.range) : '') + ' · ' + selText(x.sel || {}),
          function () { loadQuery(x, true); }));
      });
      return;
    }
    ul.appendChild(el('li', 'muted', 'Loading…'));
    api('GET', '/api/queries').then(jsonOrThrow).then(function (list) {
      if (seq !== S.homeSeq) return;
      if (!Array.isArray(list)) throw new Error('Unexpected response from server');
      clear(ul);
      if (!list.length) { homeEmpty('No saved queries yet — use ⋯ → Save query'); return; }
      list.forEach(function (x) {
        var li = qItem(x, x.name, (x.mode === 'nosql' ? 'NoSQL' : 'Simple') + ' · ' + (validRange(x.range) ? rangeText(x.range) : '') + ' · ' + selText(x), function () { loadQuery(x, true); });
        li.appendChild(btn('btn small danger', 'Delete', function () { deleteSaved(x); }));
        ul.appendChild(li);
      });
    }).catch(function (e) { if (seq !== S.homeSeq) return; clear(ul); var m = failMsg('Could not load saved queries: ', e); if (m) ul.appendChild(el('li', 'error', m)); });
  }
  function deleteSaved(x) {
    ui.confirm({ title: 'Delete saved query', body: 'Delete saved query "' + x.name + '"?', ok: 'Delete', danger: true }).then(function (yes) {
      if (!yes) return;
      api('DELETE', '/api/queries/' + encodeURIComponent(String(x.id))).then(function (r) {
        if (!r.ok && r.status !== 404) return errText(r).then(function (m) { throw new Error(m); });
        renderHome();
      }).catch(function (e) { var m = failMsg('Delete failed: ', e); if (m) setMsg($('q-error'), m); });
    });
  }
  function saveQuery() {
    openPop('more-menu', false); $('more').focus(); setMsg($('q-error'), ''); // the menu item is gone; the name dialog returns focus to the menu button
    var q = $('q').value.trim(), sel = selection();
    if (!sel) { setMsg($('q-error'), 'Select at least one log or log set on the Log Sources panel.'); return; }
    if (charLen(q) > Q_MAX) { setMsg($('q-error'), 'Query must be at most ' + Q_MAX + ' characters.'); return; }
    if (sel.webhooks && sel.webhooks.length > WH_SAVE_MAX) { setMsg($('q-error'), 'A saved query can name at most ' + WH_SAVE_MAX + ' individual logs; select whole log sets instead.'); return; }
    ui.ask({ title: 'Save query', label: 'Name for this query (1–' + NAME_MAX + ' characters):', max: NAME_MAX }).then(function (name) {
      if (name === null) return;
      var body = { name: name, mode: S.mode, q: q, range: S.range };
      if (S.sort === 'asc') body.sort = 'asc'; // absent = desc (D27); keeps desc saves valid on servers without D27
      Object.keys(sel).forEach(function (k) { body[k] = sel[k]; });
      api('POST', '/api/queries', body).then(function (r) { return r.status === 201 || r.ok ? r.json() : errText(r).then(function (m) { throw new Error(m); }); })
        .then(function () { $('q-hint').textContent = 'Saved query "' + name + '".'; if (!$('home').hidden && S.sub === 'saved') renderHome(); })
        .catch(function (e) { var m = failMsg('Could not save query: ', e); if (m) setMsg($('q-error'), m); });
    });
  }
  function resetSearch() {
    S.seq++; S.sel = Object.create(null); S.rows = []; S.req = null; S.next = null; S.hist = null; S.drill = false;
    clear($('res-body')); clear($('tl')); clear($('home-list'));
  }

  function bootSearch() {
    $('ls-filter').addEventListener('input', renderLS);
    $('ls-clear').addEventListener('click', function () { S.sel = Object.create(null); renderLS(); });
    $('ls-hide').addEventListener('click', function () { show($('ls'), false); show($('ls-show'), true); $('ls-show').focus(); });
    $('ls-show').addEventListener('click', function () { show($('ls'), true); show($('ls-show'), false); $('ls-filter').focus(); });
    $('sb-collapse').addEventListener('click', function () {
      var c = !$('sb').hidden; show($('sb'), !c); show($('sb-mini'), c); updateMini();
      this.setAttribute('aria-expanded', String(!c)); this.textContent = c ? '⌄ Expand Search Bar' : '⌃ Collapse Search Bar';
    });
    Array.prototype.forEach.call(document.querySelectorAll('.seg-b[data-mode]'), function (b) { b.addEventListener('click', function () { setMode(b.dataset.mode); }); });
    Array.prototype.forEach.call(document.querySelectorAll('.seg-b[data-sort]'), function (b) {
      b.addEventListener('click', function () { var ch = b.dataset.sort !== S.sort; setSort(b.dataset.sort); if (ch && S.req && !$('data').hidden) run(); });
    });
    $('q').addEventListener('input', syncEditor);
    $('q').addEventListener('scroll', function () { $('q-gutter').scrollTop = $('q').scrollTop; });
    $('q').addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); if (!$('run').disabled) run(); } });
    $('q-clear').addEventListener('click', function () { $('q').value = ''; syncEditor(); $('q').focus(); });
    $('run').addEventListener('click', run); $('mini-run').addEventListener('click', run);
    // time range
    REL.forEach(function (r) {
      var b = btn('opt', r[1], function () { setRange({ type: 'relative', ms: r[0] }); openPop('tr-pop', false); $('tr-input').focus(); });
      b.dataset.ms = r[0]; $('tr-rel').appendChild(b);
    });
    $('tr-input').addEventListener('click', function () { openPop('tr-pop', true); });
    $('tr-input').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); if (typedRange()) { setMsg($('q-error'), ''); openPop('tr-pop', false); } }
      else if (e.key === 'ArrowDown') { e.preventDefault(); openPop('tr-pop', true); var f = $('tr-pop').querySelector('.tab[aria-selected="true"]'); if (f) f.focus(); }
    });
    $('tr-input').addEventListener('change', function () { if (typedRange()) setMsg($('q-error'), ''); });
    Array.prototype.forEach.call(document.querySelectorAll('#tr-pop .tab'), function (b) { b.addEventListener('click', function () { trTab(b.dataset.tt); }); });
    $('cal-prev').addEventListener('click', function () { S.calM = new Date(S.calM.getFullYear(), S.calM.getMonth() - 1, 1); renderCal(); });
    $('cal-next').addEventListener('click', function () { S.calM = new Date(S.calM.getFullYear(), S.calM.getMonth() + 1, 1); renderCal(); });
    $('tr-apply').addEventListener('click', applyCal);
    trTab('relative');
    // menus
    $('more').addEventListener('click', function () { openPop('more-menu', $('more-menu').hidden); if (!$('more-menu').hidden) $('save-q').focus(); });
    $('save-q').addEventListener('click', saveQuery);
    $('keys-btn').addEventListener('click', function () { openPop('keys-pop', $('keys-pop').hidden); var f = $('keys-pop').querySelector('input, button'); if (f && !$('keys-pop').hidden) f.focus(); });
    document.addEventListener('mousedown', function (e) { var p = popOf(e.target); POPS.forEach(function (x) { if (x[0] !== p) openPop(x[0], false); }); });
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      POPS.forEach(function (x) { if (!$(x[0]).hidden) { openPop(x[0], false); $(x[1]).focus(); } });
    });
    // tabs
    $('tab-home').addEventListener('click', function () { showTab('home'); });
    $('tab-data').addEventListener('click', function () { showTab('data'); });
    $('tl-toggle').addEventListener('click', function () { S.tlHidden = !S.tlHidden; renderTL(); });
    Array.prototype.forEach.call(document.querySelectorAll('.subnav button'), function (b) { b.addEventListener('click', function () { S.sub = b.dataset.sub; renderHome(); }); });
    $('more-btn').addEventListener('click', loadMore);
    setMode('simple'); setSort('desc'); setRange(S.range); syncEditor();
  }

  /* rules */
  function clip(s) { s = String(s); return s.length > 300 ? s.slice(0, 300) + '…' : s; }
  function termLine(td, label, list) {
    var d = el('div', null, label);
    list.forEach(function (t, i) { if (i) d.appendChild(document.createTextNode(' · ')); d.appendChild(el('code', null, clip(t))); });
    td.appendChild(d);
  }
  function ruleMode() {
    var m = modeOf('r-mode'); $('r-hint').textContent = RULE_HINTS[m];
    show($('r-basic'), m === 'basic'); show($('r-nosql'), m === 'nosql');
  }
  /* present needs >= 1 row, absent may be empty; both cap at TERM_MAX */
  function syncTerms() {
    [['r-present', 'r-add-p', 1], ['r-absent', 'r-add-a', 0]].forEach(function (x) {
      var rows = $(x[0]).children;
      $(x[1]).disabled = rows.length >= TERM_MAX;
      Array.prototype.forEach.call(rows, function (row) { row.lastChild.disabled = rows.length <= x[2]; });
    });
  }
  function addTerm(id) {
    var row = el('div', 'term'), inp = el('input');
    inp.type = 'text'; inp.maxLength = 1024; inp.spellcheck = false; inp.autocomplete = 'off';
    inp.setAttribute('aria-label', id === 'r-present' ? 'String that must be present' : 'String that must not be present');
    var x = btn('btn small', '×', function () { row.remove(); syncTerms(); });
    x.title = 'Remove string'; x.setAttribute('aria-label', 'Remove string');
    row.appendChild(inp); row.appendChild(x); $(id).appendChild(row); syncTerms();
    return inp;
  }
  function resetTerms() { clear($('r-present')); clear($('r-absent')); addTerm('r-present'); }
  function terms(id) {
    return Array.prototype.map.call($(id).querySelectorAll('input'), function (i) { return i.value; }).filter(function (v) { return v !== ''; });
  }
  function check(val, label) { var l = el('label', 'check'), i = el('input'); i.type = 'checkbox'; i.value = val; l.appendChild(i); l.appendChild(document.createTextNode(' ' + label)); return l; }
  /* Sources grouped by category; the category button only ticks that category's current webhooks (D50 pick helper). */
  function renderSrcs() {
    var box = $('r-srcs'), on = {}; checkedVals(box).forEach(function (id) { on[id] = 1; }); clear(box);
    Object.keys(CATEGORIES).forEach(function (c) {
      var hs = hooksIn(c); if (!hs.length) return;
      var ls = hs.map(function (h) { var l = check(h.id, h.name); l.firstChild.checked = !!on[h.id]; return l; });
      var hd = el('div', 'src-cat', CATEGORIES[c] + ' '), set = function (v) { return function () { ls.forEach(function (l) { l.firstChild.checked = v; }); }; };
      hd.appendChild(btn('link', 'Select all', set(true))); hd.appendChild(document.createTextNode(' · '));
      hd.appendChild(btn('link', 'Deselect all', set(false)));
      hd.lastChild.setAttribute('aria-label', 'Deselect all ' + CATEGORIES[c] + ' sources'); hd.children[0].setAttribute('aria-label', 'Select all ' + CATEGORIES[c] + ' sources');
      box.appendChild(hd); ls.forEach(function (l) { box.appendChild(l); });
    });
    if (!box.firstChild) { box.appendChild(el('p', 'muted', 'No webhooks yet: create one first.')); return; }
    // D64: global select/deselect above the list
    var all = function (v) { return function () { Array.prototype.forEach.call(box.querySelectorAll('input'), function (i) { i.checked = v; }); }; };
    var top = el('div', 'src-all');
    top.appendChild(btn('btn small', 'Select all', all(true))); top.appendChild(btn('btn small', 'Deselect all', all(false)));
    top.children[0].id = 'r-src-all'; top.children[1].id = 'r-src-none';
    box.insertBefore(top, box.firstChild);
  }
  function loadRules() {
    renderSrcs();
    api('GET', '/api/rules').then(jsonOrThrow).then(function (list) {
      if (!Array.isArray(list)) throw new Error('Unexpected response from server');
      var body = $('r-body'); clear(body);
      $('r-count').textContent = list.length ? '(' + list.length + ')' : '';
      show($('r-table'), list.length > 0); show($('r-empty'), list.length === 0);
      list.forEach(function (r) {
        var tr = el('tr', 'hook');
        tr.appendChild(el('td', null, r.name));
        tr.appendChild(el('td', null, MODES[r.mode] || r.mode));
        var tp = el('td', 'pat'); tr.appendChild(tp);
        if (Array.isArray(r.present)) {
          termLine(tp, '', r.present);
          if (Array.isArray(r.absent) && r.absent.length) termLine(tp, 'NOT: ', r.absent);
        } else tp.textContent = clip(r.pattern);
        tr.appendChild(el('td', null, (Array.isArray(r.sources) ? r.sources : []).map(function (id) { var h = hookById(id); return h ? h.name : '(deleted)'; }).join(', ') || '—'));
        var te = el('td'); te.appendChild(el('span', 'pill ' + (r.enabled ? 'on' : 'off'), r.enabled ? 'yes' : 'no')); tr.appendChild(te);
        tr.appendChild(emailCell(r));
        tr.appendChild(el('td', null, fmtTime(r.created_at)));
        var ta = el('td', 'actions'), del = el('button', 'btn small danger', 'Delete'); del.type = 'button';
        del.addEventListener('click', function () { deleteRule(r); });
        ta.appendChild(btn('btn small', 'Edit', function () { editRule(r); }));
        ta.appendChild(del); tr.appendChild(ta); body.appendChild(tr);
      });
    }).catch(function (e) { var m = failMsg('Could not load rules: ', e); if (m) setMsg($('app-error'), m); });
  }
  /* M9 (D51): Edit reuses the create form; Save = PUT with the create body. ruleEdit = id being edited, or null. */
  var ruleEdit = null;
  function fillTerms(id, list) { list.forEach(function (t) { addTerm(id).value = String(t); }); }
  function editRule(r) {
    endEdit();
    ruleEdit = String(r.id);
    $('r-name').value = String(r.name || '');
    $('r-enabled').checked = !!r.enabled;
    $('r-email').checked = !!r.email_on_alert; $('r-email-to').value = String(r.email_to || '');
    var basic = r.mode !== 'nosql';
    document.querySelector('input[name="r-mode"][value="' + (basic ? 'basic' : 'nosql') + '"]').checked = true;
    clear($('r-present')); clear($('r-absent'));
    if (r.mode === 'basic') { fillTerms('r-present', Array.isArray(r.present) ? r.present : []); fillTerms('r-absent', Array.isArray(r.absent) ? r.absent : []); }
    else if (basic) { // legacy text/hex rule: one Basic string with the same syntax; saved as Basic
      var p = String(r.pattern || ''); fillTerms('r-present', [r.mode === 'hex' && p.trim()[0] !== '{' ? '{ ' + p.trim() + ' }' : p]);
    } else $('r-pattern').value = String(r.pattern || '');
    if (!$('r-present').children.length) addTerm('r-present');
    var on = {}; (Array.isArray(r.sources) ? r.sources : []).forEach(function (s) { on[String(s)] = 1; });
    renderSrcs(); Array.prototype.forEach.call($('r-srcs').querySelectorAll('input'), function (i) { i.checked = !!on[i.value]; });
    ruleMode();
    if (basic && r.mode !== 'basic') $('r-hint').textContent = 'This ' + (MODES[r.mode] || r.mode) + ' rule will be saved as a Basic rule. ' + RULE_HINTS.basic;
    $('r-title').textContent = 'Edit rule "' + String(r.name) + '"';
    $('r-go').textContent = 'Save changes'; show($('r-cancel'), true); setMsg($('r-error'), '');
    $('rule-form').scrollIntoView({ block: 'start' }); $('r-name').focus();
  }
  function endEdit() {
    if (ruleEdit === null) return;
    ruleEdit = null;
    $('rule-form').reset(); resetTerms(); renderSrcs(); ruleMode();
    $('r-title').textContent = 'New rule'; $('r-go').textContent = 'Create rule'; show($('r-cancel'), false); setMsg($('r-error'), '');
  }
  function deleteRule(r) {
    ui.confirm({ title: 'Delete rule', body: 'Delete rule "' + r.name + '"?', ok: 'Delete', danger: true }).then(function (yes) {
      if (!yes) return;
      api('DELETE', '/api/rules/' + encodeURIComponent(String(r.id))).then(function (res) {
        if (!res.ok) return errText(res).then(function (m) { throw new Error(m); });
        if (ruleEdit === String(r.id)) endEdit();
        loadRules();
      }).catch(function (e) { var m = failMsg('Delete failed: ', e); if (m) setMsg($('app-error'), m); });
    });
  }
  function submitRule(ev) {
    ev.preventDefault();
    var name = $('r-name').value.trim(), mode = modeOf('r-mode');
    var body = { name: name, mode: mode, sources: checkedVals($('r-srcs')), enabled: $('r-enabled').checked, email_on_alert: $('r-email').checked };
    if (charLen(name) < 1 || charLen(name) > NAME_MAX) { setMsg($('r-error'), 'Name must be 1–' + NAME_MAX + ' characters.'); return; }
    var to = emailField('r-email-to'); if (to === null) { setMsg($('r-error'), EMAIL_BAD); $('r-email-to').focus(); return; }
    if (to) body.email_to = to;
    if (mode === 'basic') {
      body.present = terms('r-present'); body.absent = terms('r-absent');
      if (!body.present.length) { setMsg($('r-error'), 'Enter at least one string that must be present.'); return; }
    } else {
      body.pattern = $('r-pattern').value;
      if (!body.pattern.trim()) { setMsg($('r-error'), 'Enter a filter.'); return; }
    }
    if (!body.sources.length) { setMsg($('r-error'), 'Choose at least one telemetry source.'); return; }
    setMsg($('r-error'), ''); $('r-go').disabled = true;
    var eid = ruleEdit;
    api(eid ? 'PUT' : 'POST', eid ? '/api/rules/' + encodeURIComponent(eid) : '/api/rules', body)
      .then(function (r) {
        if (eid && r.status === 404) { endEdit(); loadRules(); throw new Error('This rule no longer exists.'); }
        return r.status === 201 || r.ok ? r.json() : errText(r).then(function (m) { throw new Error(m); });
      })
      .then(function () { if (eid) endEdit(); else { $('rule-form').reset(); resetTerms(); ruleMode(); } loadRules(); })
      .catch(function (e) { var m = failMsg('', e); if (m !== null) setMsg($('r-error'), m); })
      .then(function () { $('r-go').disabled = false; });
  }

  /* alerts */
  var aFilter = null; // {id, name}: list narrowed to one alert name
  function loadGroups() {
    api('GET', '/api/alerts/groups').then(jsonOrThrow).then(function (list) {
      if (!Array.isArray(list)) throw new Error('Unexpected response from server');
      var body = $('g-body'); clear(body);
      show($('g-table'), list.length > 0); show($('g-empty'), list.length === 0);
      list.forEach(function (g) {
        var tr = el('tr', 'hook'), n = Number(g.count) || 0, tn = el('td'), hit = g.kind === 'hit';
        var gname = hit ? 'Endpoint hit — ' + String(g.webhook_name || hookName(g.webhook_id)) : String(g.rule_name);
        // D60: hit groups have no rule to filter on, so their name is plain text
        if (hit) tn.appendChild(el('span', null, gname));
        else tn.appendChild(btn('link', gname, function () { aFilter = { kind: 'rule', id: g.rule_id, name: g.rule_name }; loadAlerts(); }));
        if (aFilter && !aFilter.name && aFilter.kind === (hit ? 'hit' : 'rule') && aFilter.id === String(hit ? g.webhook_id : g.rule_id)) { aFilter.name = gname; filterNote(); }
        tr.appendChild(tn);
        tr.appendChild(el('td', 'num', String(n))); tr.appendChild(el('td', null, fmtTime(g.last)));
        var ta = el('td', 'actions');
        ta.appendChild(btn('btn small', 'Close ' + n + ' alert' + (n === 1 ? '' : 's') + '…', function () {
          openClose(hit ? { webhooks: [String(g.webhook_id)] } : { rules: [String(g.rule_id)] }, n,
            'all ' + n + ' open alert' + (n === 1 ? '' : 's') + (hit ? ' from "' + gname + '"' : ' named "' + g.rule_name + '"'));
        }));
        tr.appendChild(ta); body.appendChild(tr);
      });
    }).catch(function (e) { var m = failMsg('Could not load alert names: ', e); if (m) setMsg($('app-error'), m); });
  }
  function filterNote() { // D66: "Showing: <group name> · [Show all]"
    var f = aFilter, n = !f ? '' : f.name || (f.kind === 'hit' ? 'Endpoint hit — ' + (hookById(f.id) ? hookById(f.id).name : 'webhook ' + f.id) : 'rule ' + f.id);
    $('a-filter').firstChild.textContent = f ? 'Showing: ' + n + ' ·' : ''; show($('a-filter'), !!f);
  }
  function unfilter() {
    aFilter = null;
    if (/^#alerts\//.test(location.hash)) history.replaceState(null, '', '#alerts');
    loadAlerts();
  }
  function loadAlerts() {
    loadGroups(); filterNote();
    var fq = !aFilter ? '' : (aFilter.kind === 'hit' ? '&kind=hit&webhook_id=' : '&rules=') + encodeURIComponent(aFilter.id); // server contract: webhook_id=<id>&kind=hit
    api('GET', '/api/alerts?limit=' + ALERT_LIMIT + ($('a-all').checked ? '&all=1' : '') + fq).then(jsonOrThrow).then(function (res) {
      var list = res && Array.isArray(res.alerts) ? res.alerts : null;
      if (!list) throw new Error('Unexpected response from server');
      var body = $('a-body'); clear(body);
      $('a-count').textContent = list.length ? '(' + list.length + ')' : '';
      show($('a-table'), list.length > 0); show($('a-empty'), list.length === 0);
      list.forEach(function (a) { body.appendChild(alertRow(a)); });
      if (aFilter && !aFilter.name && list.length) { aFilter.name = aFilter.kind === 'hit' ? 'Endpoint hit — ' + hookName(list[0].webhook_id) : String(list[0].rule_name); filterNote(); }
      markLinked('a', alertRow);
    }).catch(function (e) {
      if (aFilter) { clear($('a-body')); show($('a-table'), false); } // never leave another group's rows under the filter note
      var m = failMsg('Could not load alerts: ', e); if (m) setMsg($('app-error'), m);
    });
  }
  function alertRow(a) {
    var tr = el('tr', 'hook'); tr.dataset.id = String(a.id);
    tr.appendChild(el('td', null, fmtTime(a.matched_at)));
    tr.appendChild(el('td', null, a.rule_name));
    tr.appendChild(el('td', null, MODES[a.mode] || a.mode));
    var tc = el('td'); tc.appendChild(catPill(a.category)); tr.appendChild(tc);
    tr.appendChild(el('td', null, hookName(a.webhook_id)));
    tr.appendChild(alertLink(a));
    var ta = el('td', 'actions');
    ta.appendChild(btn('btn small', 'Close…', function () { openClose({ id: String(a.id) }, 1, 'alert "' + a.rule_name + '" at ' + fmtTime(a.matched_at)); }));
    if (a.category === 'endpoint' && anyTreeSchema() && /^[0-9a-f]{24}$/.test(String(a.event_id))) ta.appendChild(btn('btn small ghost pt-open', 'Process tree', function () { location.hash = '#tree/' + a.event_id; }));
    tr.appendChild(ta); return tr;
  }
  function alertLink(a) {
    var td = el('td'), link = el('a', null, a.rule_name + ' @ ' + fmtTime(a.matched_at));
    link.href = '#event/' + encodeURIComponent(a.event_id) + '?alert=' + encodeURIComponent(a.id);
    td.appendChild(link); return td;
  }

  /* M10 (D54/D56): closing writes a closure record and archives the alert; the UI never deletes alerts. */
  var DISPO = { true_positive: 'True positive', false_positive: 'False positive', benign: 'Benign', duplicate: 'Duplicate', test: 'Test', other: 'Other' };
  var SEV = { informational: 'Informational', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
  var KIND = { analyst: 'SOC analyst', ai: 'AI agent' };
  var closing = null; // {target: {id} | {rules: [id]} | {webhooks: [id]}, back: element to refocus}
  function addOpts(sel, map) { Object.keys(map).forEach(function (k) { var o = el('option', null, map[k]); o.value = k; sel.appendChild(o); }); }
  function closeErrs() { Array.prototype.forEach.call($('close-form').querySelectorAll('.error'), function (p) { setMsg(p, ''); }); }
  function closeKind() {
    var ai = $('c-kind').value === 'ai';
    show($('c-ai'), ai); $('c-by-l').textContent = ai ? 'AI agent and model' : 'Analyst name';
  }
  function openClose(target, n, what) {
    $('close-form').reset(); closeErrs(); closeKind(); $('c-go').disabled = false;
    closing = { target: target, back: document.activeElement };
    var t = n === 1 ? 'Close alert' : 'Close ' + n + ' alerts';
    $('c-title').textContent = t; $('c-go').textContent = t;
    $('c-note').textContent = 'Closing ' + what + '. ' + (n === 1 ? 'It is' : 'They are') + ' archived with this record, not deleted, and can be reviewed in the Archive. Archived alerts cannot be reopened or edited.';
    $('close-dialog').showModal(); $('c-by').focus();
  }
  function closeField(id, req, max, label) { // trimmed value, '' if empty and optional, null if invalid (error shown)
    var v = $('c-' + id).value.trim(), n = charLen(v);
    var m = req && !n ? label + ' is required.' : n > max ? label + ' must be at most ' + max + ' characters.' : '';
    setMsg($('ce-' + id), m); return m ? null : v;
  }
  function closureBody() {
    var ai = $('c-kind').value === 'ai', c = ai ? { closed_by_kind: 'ai' } : {}, ok = true; // D63: all optional; analyst is the server default
    var put = function (k, v) { if (v === null) ok = false; else if (v !== '') c[k] = v; };
    put('closed_by', closeField('by', false, NAME_MAX, ai ? 'AI agent and model' : 'Analyst name'));
    if (DISPO[$('c-dispo').value]) c.disposition = $('c-dispo').value;
    put('reasoning', closeField('reason', false, 8192, 'Reasoning'));
    if (SEV[$('c-sev').value]) c.severity = $('c-sev').value;
    put('actions_taken', closeField('actions', false, 4096, 'Actions taken'));
    var iocs = $('c-iocs').value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    var im = iocs.length > 64 ? 'At most 64 IOCs.' : iocs.some(function (s) { return charLen(s) > 512; }) ? 'Each IOC must be at most 512 characters.' : '';
    setMsg($('ce-iocs'), im); put('iocs', im ? null : iocs.length ? iocs : '');
    put('ticket_ref', closeField('ticket', false, 256, 'Ticket reference'));
    var cf = $('c-conf').value.trim(), cm = ai && cf && !(/^\d{1,3}$/.test(cf) && +cf <= 100) ? 'Confidence must be a whole number from 0 to 100.' : '';
    setMsg($('ce-conf'), cm); if (cm) ok = false; else if (ai && cf) c.ai_confidence = +cf;
    if (ok) return c;
    var bad = $('close-form').querySelector('.error:not([hidden])'); if (bad) bad.previousElementSibling.focus();
    return null;
  }
  function bulkBody(t, c) { // D60/D63: exactly one selector; omit an empty closure
    var b = t.webhooks ? { webhooks: t.webhooks } : { rules: t.rules };
    if (Object.keys(c).length) b.closure = c;
    return b;
  }
  function submitClose(ev) {
    ev.preventDefault();
    var c = closureBody(), t = closing && closing.target; if (!c || !t) return;
    setMsg($('c-error'), ''); $('c-go').disabled = true;
    (t.id ? api('POST', '/api/alerts/' + encodeURIComponent(t.id) + '/close', c) : api('POST', '/api/alerts/close', bulkBody(t, c)))
      .then(jsonOrThrow).then(function (res) {
        var n = Number(res && res.closed) || 0;
        $('close-dialog').close();
        if (linked && !linked.closed) { linked = null; if (/^#alert\//.test(location.hash)) history.replaceState(null, '', '#alerts'); } // it may be the one just closed
        setMsg($('a-msg'), 'Closed and archived ' + n + ' alert' + (n === 1 ? '' : 's') + '.');
        loadAlerts();
      }).catch(function (e) {
        if (e && e.message === 'handled') { $('close-dialog').close(); return; }
        setMsg($('c-error'), 'Could not close: ' + (e && e.message ? e.message : 'network error'));
        loadAlerts(); // a 404/409 means the list is stale
      }).then(function () { $('c-go').disabled = false; });
  }
  function closeDone() { // dialog 'close' event: Cancel, Esc or success
    var b = closing && closing.back; closing = null;
    if (b && b.isConnected) b.focus();
  }

  /* D58: IOC chips. Type is display-only; the stored value is shown and copied verbatim. */
  function ipv4(s) { var p = s.split('.'); return p.length === 4 && p.every(function (o) { return /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(o); }); }
  function ipv6(s) {
    var h = s.split('::'); if (h.length > 2) return false;
    var g = [].concat.apply([], h.map(function (x) { return x ? x.split(':') : []; })), n = g.length;
    if (n && h[h.length - 1] && g[n - 1].indexOf('.') >= 0) { if (!ipv4(g[n - 1])) return false; g.pop(); n++; } // embedded IPv4 tail fills 2 groups
    return g.every(function (x) { return /^[0-9a-f]{1,4}$/i.test(x); }) && (h.length === 2 ? n < 8 : n === 8);
  }
  function hostname(s) {
    var l = s.split('.');
    return s.length <= 253 && l.length > 1 && !/^\d+$/.test(l[l.length - 1]) && l.every(function (x) { return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(x); });
  }
  function iocType(s) {
    var c = /^(.+)\/(0|[1-9]\d{0,2})$/.exec(s), at = s.indexOf('@');
    if (ipv4(s)) return 'IPv4';
    if (ipv6(s)) return 'IPv6';
    if (c && (ipv4(c[1]) ? +c[2] <= 32 : ipv6(c[1]) && +c[2] <= 128)) return 'CIDR';
    if (/^[a-z][a-z0-9+.-]*:\/\/[^\s/?#]+\S*$/i.test(s)) return 'URL';
    if (at > 0 && !/\s/.test(s.slice(0, at)) && hostname(s.slice(at + 1))) return 'Email';
    var hx = /^[0-9a-f]+$/i.test(s) ? { 32: 'MD5', 40: 'SHA1', 64: 'SHA256' }[s.length] : '';
    return hx || (hostname(s) ? 'Hostname' : 'String');
  }
  function copyIoc(btn, val, v) {
    var say = function (m) { $('copy-live').textContent = m; };
    var ok = function () { say('Copied ' + clip(v)); btn.textContent = 'Copied'; clearTimeout(btn.flip); btn.flip = setTimeout(function () { btn.textContent = 'Copy'; }, 1500); };
    var fail = function () { var r = document.createRange(), sel = window.getSelection(); r.selectNodeContents(val); sel.removeAllRanges(); sel.addRange(r); say('Press Ctrl+C to copy'); };
    var p; try { p = navigator.clipboard.writeText(v); } catch (e) { p = null; }
    if (p && typeof p.then === 'function') p.then(ok, fail); else fail();
  }
  function iocChips(list) {
    var ul = el('ul', 'iocs');
    list.forEach(function (v) {
      v = String(v); var t = iocType(v), li = el('li', 'chip'), val = el('code', 'ioc-val', v), b = el('button', 'ioc-copy', 'Copy');
      b.type = 'button'; b.setAttribute('aria-label', 'Copy ' + t + ' ' + clip(v));
      b.addEventListener('click', function () { copyIoc(b, val, v); });
      li.appendChild(el('span', 'ioc-type', t)); li.appendChild(val); li.appendChild(b); ul.appendChild(li);
    });
    return ul;
  }
  /* Archive: closed alerts, read-only */
  function minuteMs(v, end) { var M = 60000, t = Math.floor(new Date(v).getTime() / M) * M; return end ? t + M - 1 : t; } // datetime-local parses as local time
  /* D57: closed alerts expire retention_days after closure.closed_at (server TTL). Policy comes from the server; on failure the copy is hidden, never guessed. */
  var retentionDays = 0;
  function renderRetention() {
    ['c-retention', 'ar-retention'].forEach(function (id) {
      $(id).textContent = retentionDays ? 'Closed alerts are kept in the archive for ' + retentionDays + (retentionDays === 1 ? ' day' : ' days') + ' after closing, then deleted automatically.' : '';
      show($(id), retentionDays > 0);
    });
  }
  function loadPolicy() {
    retentionDays = 0; renderRetention();
    api('GET', '/api/archive/policy').then(jsonOrThrow).then(function (p) {
      var n = isObj(p) ? p.retention_days : NaN;
      if (!Number.isInteger(n) || n < 1 || n > 3650) throw new Error('Unexpected response from server');
      retentionDays = n; renderRetention();
      if (!$('page-archive').hidden) loadArchive(); // rows rendered before the policy arrived lack deletion dates
    }).catch(function () { retentionDays = 0; renderRetention(); });
  }
  /* Absolute time (TTL counts seconds, so DST does not shift it), shown as the local calendar date. */
  function deleteOn(closedMs) { return fmtLocal(closedMs + retentionDays * 86400000).slice(0, 10); }
  function loadArchive() {
    var f = $('ar-from').value, t = $('ar-to').value, from = f ? minuteMs(f) : NaN, to = t ? minuteMs(t, true) : NaN;
    if ((f && isNaN(from)) || (t && isNaN(to))) { setMsg($('ar-error'), 'Invalid date.'); return; }
    if (f && t && from > to) { setMsg($('ar-error'), '"Closed from" must not be after "Closed to".'); return; }
    setMsg($('ar-error'), '');
    var qs = '?status=closed&all=1&limit=' + ALERT_LIMIT + ($('ar-dispo').value ? '&disposition=' + encodeURIComponent($('ar-dispo').value) : '') +
      ($('ar-kind').value ? '&closed_by_kind=' + encodeURIComponent($('ar-kind').value) : '') + (f ? '&from=' + from : '') + (t ? '&to=' + to : '');
    api('GET', '/api/alerts' + qs).then(jsonOrThrow).then(function (res) {
      var list = res && Array.isArray(res.alerts) ? res.alerts : null;
      if (!list) throw new Error('Unexpected response from server');
      var body = $('ar-body'); clear(body);
      $('ar-count').textContent = list.length ? '(' + list.length + ')' : '';
      show($('ar-table'), list.length > 0); show($('ar-empty'), list.length === 0);
      list.forEach(function (a) { body.appendChild(archRow(a)); });
      markLinked('ar', archRow);
    }).catch(function (e) { var m = failMsg('Could not load archive: ', e); if (m) setMsg($('ar-error'), m); });
  }
  function archRow(a) {
    var c = isObj(a.closure) ? a.closure : {}, tr = el('tr', 'hook'), d = new Date(Number(c.closed_at));
    tr.dataset.id = String(a.id);
    var tw = el('td', 'when'); tw.appendChild(el('div', null, isNaN(d.getTime()) ? '—' : fmtLocal(d.getTime()) + ' ' + tzName(d.getTime())));
    tw.appendChild(el('div', 'muted', isNaN(d.getTime()) ? '' : d.toISOString()));
    if (retentionDays && !isNaN(d.getTime())) tw.appendChild(el('div', 'muted', 'Deleted on ' + deleteOn(d.getTime())));
    tr.appendChild(tw);
    tr.appendChild(alertLink(a));
    var tb = el('td'); tb.appendChild(el('div', null, String(c.closed_by || '—'))); tb.appendChild(el('div', 'muted', KIND[c.closed_by_kind] || String(c.closed_by_kind || '')));
    if (c.ai_confidence !== undefined) tb.appendChild(el('div', 'muted', 'Confidence ' + c.ai_confidence + '%'));
    tr.appendChild(tb);
    tr.appendChild(el('td', null, DISPO[c.disposition] || String(c.disposition || '—')));
    tr.appendChild(el('td', null, c.severity ? SEV[c.severity] || String(c.severity) : '—'));
    var tr2 = el('td', 'closure');
    [['Reasoning', c.reasoning], ['Actions taken', c.actions_taken], ['Ticket', c.ticket_ref]].forEach(function (x) {
      if (x[1]) { var p = el('div'); p.appendChild(el('b', null, x[0] + ': ')); p.appendChild(document.createTextNode(String(x[1]))); tr2.appendChild(p); }
    });
    if (Array.isArray(c.iocs) && c.iocs.length) { var p = el('div'); p.appendChild(el('b', null, 'IOCs: ')); p.appendChild(iocChips(c.iocs)); tr2.appendChild(p); }
    if (!tr2.firstChild) tr2.textContent = '—';
    tr.appendChild(tr2); return tr;
  }

  /* ---------- boot ---------- */
  function boot() {
    $('login-form').addEventListener('submit', submitLogin);
    $('btn-create').addEventListener('click', openCreate);
    $('ui-form').addEventListener('submit', uiSubmit);
    $('ui-cancel').addEventListener('click', uiCancel);
    $('ui-dialog').addEventListener('cancel', function (e) { e.preventDefault(); uiCancel(); }); // Esc
    $('ui-dialog').addEventListener('click', function (e) { if (e.target === $('ui-dialog')) uiCancel(); }); // backdrop
    $('btn-refresh').addEventListener('click', function () { loadHooks().then(route); });
    window.addEventListener('hashchange', function (e) {
      var i = typeof e.oldURL === 'string' ? e.oldURL.indexOf('#') : -1; lastHash = i < 0 ? '' : e.oldURL.slice(i + 1);
      if (!$('view-app').hidden) route();
    });
    if (window.SIEMProcTree) window.SIEMProcTree.init({ api: api, copy: copyIoc, fmtTime: fmtTime });
    if (window.SIEMSchemas) window.SIEMSchemas.load().then(function () { if (S.rows.length) renderRows(); if (pages.cur === 'alerts' && !$('view-app').hidden) loadAlerts(); });
    // Clicking the current page's link fires no hashchange, so reload it like Refresh does.
    $('nav').addEventListener('click', function (e) { if (e.target.getAttribute('href') === location.hash) loadHooks().then(route); });
    bootSearch();
    $('rule-form').addEventListener('submit', submitRule);
    $('n-form').addEventListener('submit', sendTest);
    $('n-refresh').addEventListener('click', function () { loadNotify(); });
    $('a-all').addEventListener('change', loadAlerts);
    $('a-unfilter').addEventListener('click', unfilter);
    addOpts($('c-dispo'), DISPO); addOpts($('c-sev'), SEV); addOpts($('ar-dispo'), DISPO);
    $('close-form').addEventListener('submit', submitClose);
    $('c-cancel').addEventListener('click', function () { $('close-dialog').close(); });
    $('close-dialog').addEventListener('close', closeDone);
    $('c-kind').addEventListener('change', closeKind);
    $('ar-form').addEventListener('submit', function (e) { e.preventDefault(); loadArchive(); });
    $('ar-reset').addEventListener('click', function () { $('ar-form').reset(); loadArchive(); });
    $('r-add-p').addEventListener('click', function () { addTerm('r-present').focus(); });
    $('r-add-a').addEventListener('click', function () { addTerm('r-absent').focus(); });
    $('r-cancel').addEventListener('click', endEdit);
    Array.prototype.forEach.call(document.getElementsByName('r-mode'), function (i) { i.addEventListener('change', ruleMode); });
    resetTerms(); ruleMode();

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
