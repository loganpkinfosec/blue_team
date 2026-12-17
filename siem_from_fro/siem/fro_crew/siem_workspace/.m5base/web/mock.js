/* Fake backend for UI development. Only loaded when the page is opened with ?mock=1.
 * Emulates PLAN.md "HTTP API": login cookie state, CSRF header requirement, 401s, create/list/delete,
 * events (includes hostile strings to prove the UI renders data as text). */
(function () {
  'use strict';
  var KEY = 'demo-demo-demo-demo-demo-demo-demo-';
  var authed = false, seq = 3;
  var hooks = [
    { id: '65a000000000000000000001', name: 'Firewall syslog', description: 'Edge FW <b>bridge</b>', category: 'network', alert_on_hit: true,
      token: 'Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9', created_at: '2026-11-20T09:15:00Z', hit_count: 1204 },
    { id: '65a000000000000000000002', name: 'EDR alerts', description: '', category: 'endpoint', alert_on_hit: false,
      token: 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU', created_at: '2026-11-22T14:02:11Z', hit_count: 0 }
  ];
  var rules = [{ id: "65b000000000000000000001", name: "cmd.exe", mode: "simple", pattern: "cmd.exe", categories: [], enabled: true, created_at: "2026-11-25T08:00:00Z" },
    { id: "65b000000000000000000002", name: "AA..B bytes", mode: "hex", pattern: "41 41 ?? 11 42", categories: ["network"], enabled: true, created_at: "2026-11-26T08:00:00Z" }];
  var alerts = [
    { id: "65d000000000000000000003", rule_id: "65b000000000000000000002", rule_name: "AA..B bytes", mode: "hex", event_id: "65c000000000000000000001", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T10:00:02Z", offset: 7, notify: true },
    { id: "65d000000000000000000004", rule_id: "65b000000000000000000001", rule_name: "deleted event", mode: "simple", event_id: "65c000000000000000000099", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T08:00:00Z", notify: true },
    { id: "65d000000000000000000001", rule_id: "65b000000000000000000001", rule_name: "cmd.exe", mode: "simple", event_id: "65c000000000000000000002", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T09:58:41Z", notify: true },
    { id: "65d000000000000000000002", rule_id: "65b000000000000000000001", rule_name: "<b>cmd.exe</b>", mode: "simple", event_id: "65c000000000000000000001", webhook_id: "65a000000000000000000002", category: "endpoint", matched_at: "2026-11-26T09:00:00Z", notify: false }
  ];
  var events = [
    { id: '65c000000000000000000001', webhook_id: '65a000000000000000000001', category: 'network', received_at: '2026-11-26T10:00:01Z', src_ip: '10.0.0.5', content_type: 'application/json', size: 42, raw: '{"action":"deny","src":"1.2.3.4"}', body: { action: 'deny', src: '1.2.3.4' } },
    { id: '65c000000000000000000002', webhook_id: '65a000000000000000000001', category: 'network', received_at: '2026-11-26T09:58:40Z', src_ip: '10.0.0.9', content_type: 'text/plain', size: 61,
      raw: '<img src=x onerror="alert(1)"><script>alert(2)</script> plain text line' }
  ];
  function json(status, obj) { return new Response(JSON.stringify(obj), { status: status, headers: { 'Content-Type': 'application/json' } }); }
  function url(t) { return 'https://gaia:8443/hook/' + t; }
  function view(h) { return { id: h.id, name: h.name, description: h.description, category: h.category, alert_on_hit: h.alert_on_hit, url: url(h.token), created_at: h.created_at, hit_count: h.hit_count }; }
  function rtoken() { var a = new Uint8Array(32); crypto.getRandomValues(a); var s = btoa(String.fromCharCode.apply(null, a)); return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function delay(v) { return new Promise(function (r) { setTimeout(function () { r(v); }, 120); }); }

  window.SIEM_MOCK_FETCH = function (path, opts) {
    opts = opts || {};
    var method = (opts.method || 'GET').toUpperCase(), h = opts.headers || {};
    var u = new URL(path, location.href), p = u.pathname, body = null;
    // ?mock=1&origin=bad: authenticated state-changing requests are refused like a wrong-Origin browser (D21; login is exempt).
    if (method !== 'GET' && p !== '/api/login' && /[?&]origin=bad(&|$)/.test(location.search)) return delay(json(403, { error: 'forbidden_origin', message: 'Origin not allowed' }));
    if (opts.body) { try { body = JSON.parse(opts.body); } catch (e) { return delay(json(400, { error: 'bad_json', message: 'Invalid JSON' })); } }
    if (p === '/api/login' && method === 'POST') {
      if (h['X-SIEM-CSRF'] !== '1') return delay(json(401, { error: 'unauthorized', message: 'Unauthorized' }));
      if (body && body.key === KEY) { authed = true; return delay(new Response(null, { status: 204 })); }
      return delay(json(401, { error: 'unauthorized', message: 'Invalid key' }));
    }
    if (!authed || (method !== 'GET' && h['X-SIEM-CSRF'] !== '1')) return delay(json(401, { error: 'unauthorized', message: 'Unauthorized' }));
    if (p === '/api/logout' && method === 'POST') { authed = false; return delay(new Response(null, { status: 204 })); }
    if (p === '/api/webhooks' && method === 'GET') return delay(json(200, hooks.map(view)));
    if (p === '/api/webhooks' && method === 'POST') {
      var cats = ['network', 'endpoint', 'service', 'third_party', 'misc'];
      if (!body || typeof body.name !== 'string' || !body.name.length || body.name.length > 128 || typeof body.description !== 'string' ||
          body.description.length > 1024 || cats.indexOf(body.category) < 0 || typeof body.alert_on_hit !== 'boolean')
        return delay(json(400, { error: 'invalid', message: 'Invalid webhook fields' }));
      var n = { id: '65a0000000000000000000' + (10 + seq++), name: body.name, description: body.description, category: body.category,
        alert_on_hit: body.alert_on_hit, token: rtoken(), created_at: new Date().toISOString(), hit_count: 0 };
      hooks.unshift(n);
      return delay(json(201, { id: n.id, token: n.token, url: url(n.token) }));
    }
    var m = /^\/api\/webhooks\/([0-9a-f]+)$/.exec(p);
    if (m && method === 'DELETE') {
      var i = hooks.findIndex(function (x) { return x.id === m[1]; });
      if (i < 0) return delay(json(404, { error: 'not_found', message: 'No such webhook' }));
      hooks.splice(i, 1); return delay(new Response(null, { status: 204 }));
    }
    if (p === '/api/rules' && method === 'GET') return delay(json(200, rules));
    if (p === '/api/rules' && method === 'POST') {
      if (!body || typeof body.name !== 'string' || !body.name || ['simple', 'hex', 'nosql'].indexOf(body.mode) < 0 || typeof body.pattern !== 'string' || !body.pattern)
        return delay(json(400, { error: 'invalid', message: 'Invalid rule fields' }));
      if (body.mode === 'nosql' && /\$where/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'operator $where not allowed' }));
      if (body.mode === 'simple' && /^\{[^}]*[^0-9a-fA-F ?}][^}]*\}/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'bad hex pattern' }));
      if (body.mode === 'hex' && !/^\s*\{?\s*([0-9a-fA-F]{2}|\?\?)(\s+([0-9a-fA-F]{2}|\?\?))*\s*\}?\s*$/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'bad hex pattern' }));
      if (body.mode !== 'nosql' && ((body.mode === 'hex' || body.pattern[0] === '{') ? !/[0-9a-fA-F]/.test(body.pattern) : /^\?+$/.test(body.pattern))) return delay(json(400, { error: 'invalid', message: 'pattern needs at least one literal byte' }));
      var r = { id: '65b0000000000000000000' + (10 + seq++), name: body.name, mode: body.mode, pattern: body.pattern, categories: body.categories || [],
        enabled: body.enabled !== false, created_at: new Date().toISOString() };
      rules.unshift(r); return delay(json(201, { id: r.id }));
    }
    var mr = /^\/api\/rules\/([0-9a-f]+)$/.exec(p);
    if (mr && method === 'DELETE') {
      var ri = rules.findIndex(function (x) { return x.id === mr[1]; });
      if (ri < 0) return delay(json(404, { error: 'not_found', message: 'No such rule' }));
      rules.splice(ri, 1); return delay(new Response(null, { status: 204 }));
    }
    if (p === '/api/alerts' && method === 'GET') {
      var all = u.searchParams.get('all') === '1';
      return delay(json(200, { alerts: alerts.filter(function (a) { return all || a.notify; }) }));
    }
    if (p === '/api/search' && method === 'POST') {
      if (!body || !body.q || (body.mode !== 'simple' && body.mode !== 'nosql')) return delay(json(400, { error: 'invalid', message: 'bad query' }));
      if (body.mode === 'nosql' && /\$where/.test(body.q)) return delay(json(400, { error: 'invalid', message: 'operator $where not allowed' }));
      var hit = events.filter(function (e) { return body.mode === 'nosql' || body.q.split(/\s+/).some(function (t) { return e.raw.indexOf(t) >= 0; }); });
      return delay(json(200, { events: hit, scanned: events.length, truncated: false }));
    }
    var me = /^\/api\/events\/([0-9a-f]{24})$/.exec(p);
    if (me && method === 'GET') {
      var ev = events.filter(function (x) { return x.id === me[1]; })[0];
      return delay(ev ? json(200, ev) : json(404, { error: 'not_found', message: 'Not found' }));
    }
    if (p === '/api/events' && method === 'GET') {
      var wh = u.searchParams.get('webhook');
      return delay(json(200, wh === '65a000000000000000000001' ? events : []));
    }
    return delay(json(404, { error: 'not_found', message: 'Not found' }));
  };
})();
