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
      token: 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU', created_at: '2026-11-22T14:02:11Z', hit_count: 0 },
    { id: '65a000000000000000000003', name: 'Auth service', description: 'SSO + API auth logs', category: 'service', alert_on_hit: false, transport: 'websocket',
      token: 'c2VydmljZXNlcnZpY2VzZXJ2aWNlc2VydmljZXNlcnZ', created_at: '2026-11-23T10:00:00Z', hit_count: 0 },
    { id: '65a000000000000000000004', name: 'Laptop fleet', description: '', category: 'endpoint', alert_on_hit: false,
      token: 'bGFwdG9wbGFwdG9wbGFwdG9wbGFwdG9wbGFwdG9wbGF', created_at: '2026-11-23T11:00:00Z', hit_count: 0 },
    { id: '65a000000000000000000005', name: 'Batch jobs', description: 'nightly cron', category: 'misc', alert_on_hit: false,
      token: 'YmF0Y2hiYXRjaGJhdGNoYmF0Y2hiYXRjaGJhdGNoYmF', created_at: '2026-11-24T12:00:00Z', hit_count: 0 }
  ];
  var rules = [{ id: "65b000000000000000000001", name: "cmd.exe", mode: "simple", pattern: "cmd.exe", sources: ["65a000000000000000000001", "65a000000000000000000002", "65a000000000000000000003", "65a000000000000000000004", "65a000000000000000000005"], enabled: true, created_at: "2026-11-25T08:00:00Z" },
    { id: "65b000000000000000000002", name: "AA..B bytes", mode: "hex", pattern: "41 41 ?? 11 42", sources: ["65a000000000000000000001", "65a000000000000000000099"], enabled: true, created_at: "2026-11-26T08:00:00Z" }];
  rules.unshift({ id: "65b000000000000000000003", name: "shell, not admin", mode: "basic", present: ["/bin/sh", "{ 2f 62 69 6e ?? }"], absent: ["admin\\?"], sources: ["65a000000000000000000002", "65a000000000000000000004"], enabled: true, created_at: "2026-12-01T08:00:00Z" });
  var alerts = [
    { id: "65d000000000000000000003", rule_id: "65b000000000000000000002", rule_name: "AA..B bytes", mode: "hex", event_id: "65c000000000000000000001", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T10:00:02Z", offset: 7, notify: true },
    { id: "65d000000000000000000004", rule_id: "65b000000000000000000001", rule_name: "deleted event", mode: "simple", event_id: "65c000000000000000000099", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T08:00:00Z", notify: true },
    { id: "65d000000000000000000001", rule_id: "65b000000000000000000001", rule_name: "cmd.exe", mode: "simple", event_id: "65c000000000000000000002", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-26T09:58:41Z", notify: true },
    { id: "65d000000000000000000002", rule_id: "65b000000000000000000001", rule_name: "<b>cmd.exe</b>", mode: "simple", event_id: "65c000000000000000000001", webhook_id: "65a000000000000000000002", category: "endpoint", matched_at: "2026-11-26T09:00:00Z", notify: false,
      email_attempts: 2, email_err: "451 <b>greylisted</b>" },
    { id: "65d000000000000000000005", rule_id: "65b000000000000000000098", rule_name: "Removed rule", mode: "simple", event_id: "65c000000000000000000002", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-25T07:00:00Z", notify: true },
    { id: "65d000000000000000000006", rule_id: "65b000000000000000000001", rule_name: "cmd.exe", mode: "simple", event_id: "65c000000000000000000002", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-24T10:00:00Z", notify: true,
      status: "closed", closure: { closed_by_kind: "analyst", closed_by: "j.doe <b>SOC</b>", disposition: "false_positive", reasoning: "Admin ran cmd.exe during patching.\nChange ticket approved.", severity: "low", actions_taken: "None", iocs: ["10.1.2.3", "<img src=x>"], ticket_ref: "CHG-1042", closed_at: Date.parse("2026-11-24T12:30:00Z") } },
    { id: "65d000000000000000000007", rule_id: "65b000000000000000000002", rule_name: "AA..B bytes", mode: "hex", event_id: "65c000000000000000000001", webhook_id: "65a000000000000000000001", category: "network", matched_at: "2026-11-25T09:00:00Z", notify: true,
      status: "closed", closure: { closed_by_kind: "ai", closed_by: "triage-bot / claude-opus-5-5", disposition: "benign", reasoning: "Known scanner signature.", ai_confidence: 87,
        // D58 chip fixtures: one per type, tricky negatives (-> String), XSS, a 500-char value that must wrap
        iocs: ["10.0.0.5", "2001:db8::1", "::ffff:192.0.2.1", "10.0.0.0/8", "2001:db8::/32", "https://evil.example/a?b=1", "bob@mail.example.com", "d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "evil-c2.example.com", "256.1.1.1", "1.2.3", "a..b", "d41d8cd98f00b204e9800998ecf8427", "10.0.0.0/33", "1::2::3", "<script>x()</script>", "x".repeat(500)], closed_at: Date.parse("2026-11-25T09:05:00Z") } }
  ];
  // D60 hit alerts (Firewall syslog has alert_on_hit) + a D63 closed alert with an empty closure (only the server defaults)
  [['65d000000000000000000011', '2026-11-24T09:05:00Z'], ['65d000000000000000000012', '2026-11-24T09:06:00Z'], ['65d000000000000000000013', '2026-11-24T09:07:00Z']].forEach(function (x) {
    alerts.push({ id: x[0], kind: 'hit', rule_id: null, rule_name: 'Endpoint hit', mode: 'hit', event_id: '65c000000000000000000003', webhook_id: '65a000000000000000000001', category: 'network', matched_at: x[1], notify: true });
  });
  alerts.push({ id: '65d000000000000000000014', kind: 'hit', rule_id: null, rule_name: 'Endpoint hit', mode: 'hit', event_id: '65c000000000000000000003', webhook_id: '65a000000000000000000001', category: 'network',
    matched_at: '2026-11-25T08:00:00Z', notify: true, status: 'closed', closure: { closed_by_kind: 'analyst', closed_at: Date.parse('2026-11-25T08:30:00Z') } });
  // D62 notify state; window.SIEM_MOCK_NOTIFY lets the harness change it (e.g. reset the 10 s test limit)
  var notify = window.SIEM_MOCK_NOTIFY = { enabled: true, configured: true, default_to: 'soc-team@example.com', from: 'siem-alerts@example.com', throttle_ms: 2000, max_per_day: 450,
    sent_last_day: 3, cap_reached: false, pending: 2, last_sent_at: '2026-11-26T10:00:00Z', last_error: null, last_test: 0 };
  // D62 strict ASCII local@domain, <= 254, no CR/LF/space/comma/<>
  function okAddr(s) { return typeof s === 'string' && s.length <= 254 && /^[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(s); }
  function badEmail(b) { // email_on_alert?: bool, email_to?: '' | addr
    if (b.email_on_alert !== undefined && typeof b.email_on_alert !== 'boolean') return 'email_on_alert must be a boolean';
    if (b.email_to !== undefined && !(b.email_to === '' || okAddr(b.email_to))) return 'email_to must be one email address';
    return null;
  }
  var events = [
    { id: '65c000000000000000000001', webhook_id: '65a000000000000000000001', category: 'network', received_at: '2026-11-26T10:00:01Z', src_ip: '10.0.0.5', content_type: 'application/json', size: 42, raw: '{"action":"deny","src":"1.2.3.4"}', body: { action: 'deny', src: '1.2.3.4' } },
    { id: '65c000000000000000000002', webhook_id: '65a000000000000000000001', category: 'network', received_at: '2026-11-26T09:58:40Z', src_ip: '10.0.0.9', content_type: 'text/plain', size: 61,
      raw: '<img src=x onerror="alert(1)"><script>alert(2)</script> plain text line' },
    { id: '65c000000000000000000003', webhook_id: '65a000000000000000000001', category: 'network', received_at: '2026-11-26T09:58:30Z', src_ip: '10.0.0.7', content_type: 'application/json', size: 35,
      raw: '{"__proto__":{"polluted":1},"ok":1}', body: JSON.parse('{"__proto__":{"polluted":1},"ok":1}') }
  ];
  events.forEach(function (e) { e.t = Date.parse(e.received_at); });
  // ~300 synthetic JSON events over the last 24h (deterministic PRNG) so histogram, paging and keys have data.
  // ?mock=1&big=1: 600 events with ~50 KB bodies, for the results-table render-time check.
  var BIG = /[?&]big=1(&|$)/.test(location.search);
  (function gen() {
    var x = 20261127, now = Date.now(), pick = function (a) { return a[Math.floor(rnd() * a.length)]; };
    function rnd() { x = (x + 0x6D2B79F5) | 0; var t = Math.imul(x ^ (x >>> 15), 1 | x); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }
    function ip() { return '10.' + Math.floor(rnd() * 255) + '.' + Math.floor(rnd() * 255) + '.' + Math.floor(rnd() * 255); }
    var mk = {
      network: function () { return { action: pick(['allow', 'deny', 'deny', 'reset']), proto: pick(['tcp', 'udp']), src: { ip: ip(), port: 1024 + Math.floor(rnd() * 60000) },
        dst: { ip: ip(), port: pick([22, 53, 80, 443, 3389]) }, bytes: Math.floor(rnd() * 90000), rule: 'fw-' + Math.floor(rnd() * 40) }; },
      endpoint: function () { return { host: pick(['ws-01', 'ws-02', 'lap-17', 'srv-db']), severity: pick(['low', 'medium', 'high']),
        process: { name: pick(['cmd.exe', 'powershell.exe', 'bash', 'curl']), pid: Math.floor(rnd() * 30000), cmdline: pick(['whoami', 'net user', 'curl http://198.51.100.4/x']) },
        user: pick(['alice', 'bob', 'svc_backup']), quarantined: rnd() < 0.2 }; },
      service: function () { return { service: pick(['auth', 'billing', 'api']), level: pick(['info', 'warn', 'error']), event: pick(['login_ok', 'login_failed', 'token_refresh']),
        user: { name: pick(['alice', 'bob', 'admin']), id: 1000 + Math.floor(rnd() * 100) }, latency_ms: Math.floor(rnd() * 900), mfa: rnd() < 0.7, tags: ['prod', pick(['eu', 'us'])] }; },
      misc: function () { return { job: pick(['backup', 'rotate-logs', 'reindex']), status: pick(['ok', 'ok', 'failed']), duration_ms: Math.floor(rnd() * 600000), note: null }; }
    };
    var pool = ['65a000000000000000000001', '65a000000000000000000001', '65a000000000000000000002', '65a000000000000000000003', '65a000000000000000000003', '65a000000000000000000004', '65a000000000000000000005'];
    for (var i = 0; i < (BIG ? 600 : 300); i++) {
      var hid = pick(pool), hk = hooks.filter(function (h) { return h.id === hid; })[0], b = mk[hk.category]();
      if (BIG) { b.items = []; for (var j = 0; j < 400; j++) b.items.push({ n: j, host: pick(['ws-01', 'srv-db']), msg: 'synthetic padding line ' + j + ' for render timing of large event bodies', ok: rnd() < 0.5 }); }
      var raw = JSON.stringify(b);
      var n = (0x100 + i).toString(16);
      events.push({ id: '65c000000000000000000000'.slice(0, 24 - n.length) + n, webhook_id: hid, category: hk.category, t: now - Math.floor(Math.pow(rnd(), 1.6) * 86400000),
        src_ip: ip(), content_type: 'application/json', size: raw.length, raw: raw, body: b });
    }
  })();
  /* ---------- M15: kp.c-shaped endpoint lines (linux-kp schema) and GET /api/proctree (PLAN D69) ----------
   * ws-01 / ws-02 share webhook 65a..002 and reuse the same seq numbers (host scoping keeps them apart); "legacy" lines on
   * 65a..004 carry no host (host_scoped:false), an ancestry with root_reached:false, a usermode helper and an exec whose
   * result line never came. ?bigtree=1 adds 1000 descendants under one make process; ?trunc=1 caps the response. */
  var KP = (function () {
    var lines = [], n = 0, base = Date.now() - 600000, tsBase = (Date.now() - 600000) * 1e6, gid = 0;
    var BIG = /[?&]bigtree=1(&|$)/.test(location.search);
    function hx(s) { // deterministic 256-hex uuid
      var h = 2166136261, o = '';
      for (var r = 0; o.length < 256; r++) { for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i) + r; h = Math.imul(h, 16777619) >>> 0; } o += ('0000000' + h.toString(16)).slice(-8); }
      return o;
    }
    function P(host, pid, comm, exe, user, uid, ppid) { return { host: host, pid: pid, comm: comm, exe: exe, user: user, uid: uid, ppid: ppid, uuid: hx(host + ':' + pid + ':' + comm) }; }
    function push(wh, body, dt, schema) {
      var id = '65f' + ('000000000000000000000' + (++n).toString(16)).slice(-21);
      var raw = JSON.stringify(body), e = { id: id, webhook_id: wh, category: 'endpoint', t: base + dt, src_ip: '10.20.0.' + (body.host === 'ws-02' ? 12 : 11),
        content_type: 'application/json', size: raw.length, raw: raw, body: body, kp: true, g: body.event === 'execve' ? gid : null };
      if (schema !== undefined) e.schema = schema; else if (n % 2) e.schema = 'linux-kp'; // half the rows carry the server's "schema", half use browser detection
      lines.push(e); return e;
    }
    function node(p, d, uidOverride) {
      var o = { depth: d, pid: p.pid, tgid: p.pid, ppid: p.ppid, uuid: p.uuid, uid: uidOverride === undefined ? p.uid : uidOverride };
      if (p.user) o.user = p.user;
      o.euid = o.uid; o.auid = p.uid === 0 && p.comm === 'systemd' ? null : 1000; o.comm = p.comm; o.exe = p.exe; o.proc = { match: false };
      return o;
    }
    /* one exec: caller c (pre-exec identity) with ancestry anc (parent first), new image file, argv chunks */
    function exec(wh, x) {
      gid++;
      var h = x.c.host, seq = x.seq, t = x.dt, ts = tsBase + x.dt * 1e6, part = 0, out = [], hb = function (o) { if (h) o.host = h; return o; };
      var p0 = hb({ event: 'execve', seq: seq, part: part++, ts_ns: ts, syscall: x.syscall === undefined ? 'execve' : x.syscall, abi: 'x64', uuid: x.c.uuid, filename: x.file });
      if (x.syscall === 'execveat') { p0.dirfd = 3; p0.dirfd_path = x.dirfd_path; p0.flags = 'AT_EMPTY_PATH'; }
      out.push(push(wh, p0, t, x.schema));
      var chunks = x.chunks || [x.argv], i0 = 0, total = 0;
      chunks.forEach(function (ch, j) {
        var o = hb({ event: 'execve', seq: seq, part: part++, argv_i: ch.i !== undefined ? ch.i : i0, argv: ch.a || ch });
        var a = ch.a || ch; i0 += a.length; total += a.join('').length + a.length;
        if (j === chunks.length - 1) { o.argv_count = x.argc || a.length + (ch.i || 0); o.argv_bytes = total; o.argv_status = 'complete'; }
        out.push(push(wh, o, t + 1));
      });
      var tree = [node(x.c, 0)].concat(x.anc.map(function (p, k) { return node(p, k + 1); }));
      out.push(push(wh, hb({ event: 'execve', seq: seq, part: part++, tree: tree, nodes: tree.length, root_reached: x.root !== false, proc_match: false }), t + 2));
      if (x.noresult) return out;
      var r = hb({ event: 'execve', seq: seq, part: part++, uuid: x.c.uuid });
      if (x.res === false) { r.started = false; r.reason = x.reason; r.waited_ns = 2000000000; }
      else if (x.res === null) { r.started = null; r.reason = 'no_memory'; }
      else { r.started = true; r.latency_ns = x.syscall === null ? null : 180000 + (x.dt % 7) * 1000; r.pid = x.c.pid; r.argv_match = !x.exec_argv; r.exe = x.exe || x.file; }
      out.push(push(wh, r, t + 3));
      if (x.exec_argv) out.push(push(wh, hb({ event: 'execve', seq: seq, part: part++, exec_argv_i: 0, exec_argv: x.exec_argv, exec_argv_count: x.exec_argv.length, exec_argv_status: 'complete' }), t + 4));
      if (x.late) out.push(push(wh, hb({ event: 'execve', seq: seq, part: part++, uuid: x.c.uuid, started_late: true }), t + 2500));
      return out;
    }
    function act(wh, p, ev, dt, extra) {
      var o = { event: ev, ts_ns: tsBase + dt * 1e6, uuid: p.uuid, pid: p.pid, comm: p.comm, exe: p.exe };
      if (p.host) o.host = p.host;
      Object.keys(extra).forEach(function (k) { o[k] = extra[k]; });
      return push(wh, o, dt);
    }
    var W2 = '65a000000000000000000002', W4 = '65a000000000000000000004';
    // ws-01: systemd -> sshd -> sshd -> bash, and bash's children
    var sd = P('ws-01', 1, 'systemd', '/usr/lib/systemd/systemd', 'root', 0, 0), ssh = P('ws-01', 812, 'sshd', '/usr/sbin/sshd', 'root', 0, 1),
      ssh2 = P('ws-01', 4401, 'sshd', '/usr/sbin/sshd', 'alice', 1000, 812), bash = P('ws-01', 4402, 'bash', '/usr/bin/bash', 'alice', 1000, 4401);
    var anc = [bash, ssh2, ssh, sd], s = 100, dt = 1000, f = {};
    function child(pid, file, argv, more) { var c = P('ws-01', pid, 'bash', '/usr/bin/bash', 'alice', 1000, 4402); var x = { c: c, anc: anc, seq: s++, dt: dt += 4000, file: file, argv: argv }; Object.keys(more || {}).forEach(function (k) { x[k] = more[k]; }); return { p: c, lines: exec(W2, x) }; }
    // bash itself came from sshd: its own exec, so the root of the chain has an exec too
    var pre = P('ws-01', 4402, 'sshd', '/usr/sbin/sshd', 'alice', 1000, 4401); pre.uuid = bash.uuid; // same process, pre-exec identity
    exec(W2, { c: pre, anc: [ssh2, ssh, sd], seq: s++, dt: dt, file: '/usr/bin/bash', argv: ['-bash'] });
    f.ls = child(4500, '/usr/bin/ls', ['ls', '-la', '/etc']);
    f.curl = child(4501, '/usr/bin/curl', ['curl', '-fsSL', 'https://example.org/install.sh', '-o', '/tmp/i.sh']);
    f.curl.p.comm = 'curl'; f.curl.p.exe = '/usr/bin/curl';
    act(W2, f.curl.p, 'send', dt + 50, { type: 'tcp', dst: '93.184.215.14:443', size: 517 });
    act(W2, f.curl.p, 'send', dt + 80, { type: 'tcp', dst: '93.184.215.14:443', size: 126 });
    act(W2, f.curl.p, 'write', dt + 120, { path: '/tmp/i.sh', fd: 5, count: 4096 });
    f.py = child(4510, './tool.py', ['./tool.py', '--scan', '<b>not markup</b>'], { exe: '/usr/bin/python3.11', exec_argv: ['/usr/bin/python3', './tool.py', '--scan', '<b>not markup</b>'] });
    f.py.p.comm = 'tool.py'; f.py.p.exe = '/usr/bin/python3.11';
    act(W2, f.py.p, 'mmap', dt + 20, { path: '/usr/lib/x86_64-linux-gnu/libssl.so.3', prot_names: ['PROT_READ', 'PROT_EXEC'], flag_names: ['MAP_PRIVATE'], len: 696320 });
    act(W2, f.py.p, 'mmap', dt + 10, { path: null, prot_names: ['PROT_READ', 'PROT_WRITE', 'PROT_EXEC'], flag_names: ['MAP_PRIVATE', 'MAP_ANONYMOUS'], len: 4096 });
    act(W2, f.py.p, 'read', dt + 30, { path: '/etc/passwd', fd: 3, count: 4096 });
    act(W2, f.py.p, 'io_uring_setup', dt + 40, { entries: 64, req_flags: 0, ret: 4, missed: 0 });
    // the python script's child: sh -c id (a grandchild of bash, inside the focus subtree)
    var pysh = P('ws-01', 4511, 'tool.py', '/usr/bin/python3.11', 'alice', 1000, 4510);
    f.pysh = { p: pysh, lines: exec(W2, { c: pysh, anc: [f.py.p, bash, ssh2, ssh, sd], seq: s++, dt: dt += 900, file: '/bin/sh', exe: '/usr/bin/dash', argv: ['sh', '-c', 'id; uname -a'] }) };
    f.tar = child(4520, '/usr/bin/tar', null, { chunks: [['tar', '-czf', '/tmp/back'], { i: 2, a: ['up-2026-12-16.tgz', '--exclude=node_mod'] }, { i: 3, a: ['ules', '/home/alice/project'] }], argc: 5 });
    f.fexec = child(4530, '', ['memfd:payload'], { syscall: 'execveat', dirfd_path: '/memfd:payload (deleted)', exe: '/memfd:payload (deleted)' });
    f.slow = child(4540, '/opt/agent/bin/agentd', ['agentd', '--once'], { res: false, reason: 'timeout', late: true });
    ['grep', 'cat', 'id', 'whoami', 'uname', 'ps', 'df', 'stat'].forEach(function (c, i) { child(4600 + i, '/usr/bin/' + c, [c, '--help']); });
    if (BIG) { // 1000 descendants: make -> 10 sh -> 10 cc -> 9 as
      var mkc = child(4700, '/usr/bin/make', ['make', '-j10']), mk = mkc.p; mk.comm = 'make'; mk.exe = '/usr/bin/make';
      for (var a1 = 0; a1 < 10; a1++) {
        var p1 = P('ws-01', 5000 + a1, 'make', '/usr/bin/make', 'alice', 1000, 4700);
        exec(W2, { c: p1, anc: [mk, bash, ssh2, ssh, sd], seq: s++, dt: dt += 3, file: '/bin/sh', exe: '/usr/bin/dash', argv: ['sh', '-c', 'cc -c f' + a1 + '.c'] });
        p1.comm = 'sh'; p1.exe = '/usr/bin/dash';
        for (var a2 = 0; a2 < 10; a2++) {
          var p2 = P('ws-01', 6000 + a1 * 10 + a2, 'sh', '/usr/bin/dash', 'alice', 1000, p1.pid);
          exec(W2, { c: p2, anc: [p1, mk, bash, ssh2, ssh, sd], seq: s++, dt: dt += 3, file: '/usr/bin/cc', exe: '/usr/bin/x86_64-linux-gnu-gcc-13', argv: ['cc', '-c', 'f' + a1 + '_' + a2 + '.c'] });
          p2.comm = 'cc'; p2.exe = '/usr/bin/x86_64-linux-gnu-gcc-13';
          for (var a3 = 0; a3 < 9; a3++) {
            var p3 = P('ws-01', 20000 + (a1 * 10 + a2) * 10 + a3, 'cc', '/usr/bin/x86_64-linux-gnu-gcc-13', 'alice', 1000, p2.pid);
            exec(W2, { c: p3, anc: [p2, p1, mk, bash, ssh2, ssh, sd], seq: s++, dt: dt += 3, file: '/usr/bin/as', argv: ['as', '-o', 'f' + a3 + '.o'] });
          }
        }
      }
      f.make = mkc;
    }
    // ws-02 reuses the same seq numbers: systemd -> cron -> sh -> backup.sh
    var sd2 = P('ws-02', 1, 'systemd', '/usr/lib/systemd/systemd', 'root', 0, 0), cron = P('ws-02', 640, 'cron', '/usr/sbin/cron', 'root', 0, 1),
      csh = P('ws-02', 9100, 'cron', '/usr/sbin/cron', 'root', 0, 640);
    f.ws2 = { lines: exec(W2, { c: csh, anc: [cron, sd2], seq: 100, dt: 2000, file: '/bin/sh', exe: '/usr/bin/dash', argv: ['/bin/sh', '-c', '/usr/local/bin/backup.sh'] }) };
    var bsh = P('ws-02', 9101, 'sh', '/usr/bin/dash', 'root', 0, 9100); csh.comm = 'sh'; csh.exe = '/usr/bin/dash';
    exec(W2, { c: bsh, anc: [csh, cron, sd2], seq: 101, dt: 2100, file: '/usr/local/bin/backup.sh', exe: '/usr/bin/bash', argv: ['/usr/local/bin/backup.sh'] });
    // legacy sender (no host): ancestry cut short (root_reached:false), a usermode helper, an exec with no result line
    var kw = P('', 88, 'kworker/u8:2', null, null, 0, 2), npm = P('', 3300, 'npm', '/usr/bin/node', 'dev', 1001, 3299), shell = P('', 3299, 'zsh', '/usr/bin/zsh', 'dev', 1001, 3001);
    var nchild = P('', 3301, 'npm', '/usr/bin/node', 'dev', 1001, 3300);
    f.legacy = { p: nchild, lines: exec(W4, { c: nchild, anc: [npm, shell], root: false, seq: 7, dt: 5000, file: '/usr/bin/node', argv: ['node', 'postinstall.js'] }) };
    var nchild2 = P('', 3302, 'npm', '/usr/bin/node', 'dev', 1001, 3300);
    f.incomplete = { p: nchild2, lines: exec(W4, { c: nchild2, anc: [npm, shell], root: false, seq: 8, dt: 5200, file: '/usr/bin/git', argv: ['git', 'rev-parse', 'HEAD'], noresult: true }) };
    act(W4, nchild, 'send', 5300, { type: 'udp', dst: '10.0.0.53:53', size: 44 });
    act(W4, { uuid: hx('orphan'), pid: 1, comm: 'x', exe: null }, 'read', 5400, { path: '/x', fd: 1, count: 1 }); // key matches no node: not shown
    f.helper = { lines: exec(W4, { c: kw, anc: [P('', 2, 'kthreadd', null, null, 0, 0)], seq: 9, dt: 6000, syscall: null, file: '/sbin/modprobe', argv: ['/sbin/modprobe', '-q', '--', 'net-pf-38'] }) };
    // a non-kp endpoint line: schema detected as null by the "server"
    var lone = push(W4, { host: 'lap-17', msg: 'login ok' }, 6100, null); lone.kp = false;
    return { lines: lines, f: f };
  })();
  KP.lines.forEach(function (e) { events.push(e); });
  alerts.push({ id: '65d000000000000000000020', rule_id: '65b000000000000000000003', rule_name: 'curl to /tmp', mode: 'basic', event_id: KP.f.curl.lines[0].id,
    webhook_id: '65a000000000000000000002', category: 'endpoint', matched_at: new Date(KP.f.curl.lines[0].t + 5000).toISOString(), notify: false });
  window.SIEM_MOCK_KP = KP.f; // ids for the UI harness
  function proctree(id) {
    var TR = /[?&]trunc=1(&|$)/.test(location.search), MAX = TR ? 40 : 4000;
    if (!isHex(id)) return json(400, { error: 'bad_id', message: 'Bad event id' });
    var e = events.filter(function (x) { return x.id === id; })[0];
    if (!e) return json(404, { error: 'not_found', message: 'Not found' });
    if (e.category !== 'endpoint' || !e.kp) return json(422, { error: 'no_tree', schema: null });
    var b = e.body, host = typeof b.host === 'string' ? b.host : null;
    var scope = events.filter(function (x) { return x.kp && x.webhook_id === e.webhook_id && (host === null ? x.body.host === undefined : x.body.host === host); });
    var groups = Object.create(null);
    scope.forEach(function (x) { if (x.g !== null) (groups[x.g] = groups[x.g] || []).push(x); });
    var treeOf = function (g) { var t = (groups[g] || []).filter(function (x) { return Array.isArray(x.body.tree); })[0]; return t ? t.body.tree : null; };
    var focus = null;
    if (b.event === 'execve') { var tr = treeOf(e.g); if (!tr) return json(422, { error: 'no_tree', schema: 'linux-kp' }); focus = tr[0].uuid; }
    else focus = b.uuid;
    if (typeof focus !== 'string') return json(422, { error: 'no_tree', schema: 'linux-kp' });
    var parent = null, keep = Object.create(null), keys = Object.create(null);
    Object.keys(groups).forEach(function (g) { var t = treeOf(g); if (t && t[0].uuid === focus && t[1]) parent = t[1].uuid; });
    Object.keys(groups).forEach(function (g) {
      var t = treeOf(g); if (!t) return;
      var on = t.some(function (n) { return n.uuid === focus || (parent !== null && n.uuid === parent && n.depth === 1); });
      if (on || String(g) === String(e.g)) { keep[g] = true; t.forEach(function (n) { keys[n.uuid] = true; }); }
    });
    var out = scope.filter(function (x) { return x.g !== null ? keep[x.g] : keys[x.body.uuid]; });
    if (e.g === null && out.indexOf(e) < 0) out.push(e);
    var cut = Math.max(0, out.length - MAX);
    out.sort(function (a, c) { return a.t - c.t; }); if (cut) out = out.slice(0, MAX);
    var res = { schema: 'linux-kp', schema_version: 1, os: 'linux', focus: focus, webhook_id: e.webhook_id,
      events: out.map(function (x) { return { id: x.id, received_at: x.t, body: x.body }; }), truncated: cut ? { events: cut } : {} };
    if (host === null) res.host_scoped = false;
    return json(200, res);
  }
  var queries = [{ id: '65e000000000000000000001', name: 'Denied firewall traffic', mode: 'simple', q: 'deny', categories: ['network'], webhooks: [],
    range: { type: 'relative', ms: 86400000 }, created_at: '2026-11-26T12:00:00Z' }];
  function out(e) {
    var o = { id: e.id, webhook_id: e.webhook_id, category: e.category, received_at: e.t, src_ip: e.src_ip, content_type: e.content_type, size: e.size, raw: e.raw };
    if (e.body) o.body = e.body;
    if (e.schema !== undefined) o.schema = e.schema;
    return o;
  }
  function path(o, k) { return k.split('.').reduce(function (v, p) { return v != null && typeof v === 'object' ? v[p] : undefined; }, o); }
  function isHex(s) { return typeof s === 'string' && /^[0-9a-f]{24}$/.test(s); }
  function int(v, lo, hi) { return typeof v === 'number' && Math.floor(v) === v && v >= lo && v <= hi; }
  var CATS = ['network', 'endpoint', 'service', 'third_party', 'misc'];
  function badList(v, ok, max) { return v !== undefined && (!Array.isArray(v) || v.length > max || v.some(function (x) { return !ok(x); })); }
  function search(b) {
    var bad = function (m) { return json(400, { error: 'invalid', message: m }); };
    var known = ['mode', 'q', 'categories', 'webhooks', 'from', 'to', 'limit', 'sort', 'cursor', 'histogram'];
    if (!b || typeof b !== 'object' || Object.keys(b).some(function (k) { return known.indexOf(k) < 0; })) return bad('unknown field');
    if ((b.mode !== 'simple' && b.mode !== 'nosql') || typeof b.q !== 'string' || b.q.length > 4096) return bad('bad query');
    if (b.sort !== undefined && b.sort !== 'asc' && b.sort !== 'desc') return bad('bad sort');
    if (b.limit !== undefined && !int(b.limit, 1, 500)) return bad('bad limit');
    if ((b.from !== undefined && !int(b.from, 0, 1e14)) || (b.to !== undefined && !int(b.to, 0, 1e14))) return bad('bad time');
    if (badList(b.categories, function (c) { return CATS.indexOf(c) >= 0; }, 5) || badList(b.webhooks, isHex, 100)) return bad('bad scope');
    if (b.histogram !== undefined && (!b.histogram || !int(b.histogram.buckets, 1, 200))) return bad('bad histogram');
    if (b.histogram && (b.from === undefined || b.to === undefined || b.from >= b.to)) return bad('histogram requires from and to');
    var off = 0;
    if (b.cursor !== undefined) { var cm = typeof b.cursor === 'string' && /^o([0-9]{1,6})$/.exec(b.cursor); if (!cm) return bad('bad cursor'); off = +cm[1]; }
    var test;
    if (b.mode === 'nosql' && b.q.trim()) {
      var f; try { f = JSON.parse(b.q); } catch (e) { return bad('query is not valid JSON'); }
      if (!f || typeof f !== 'object' || Array.isArray(f)) return bad('query must be an object');
      if (/\$where/.test(b.q)) return bad('operator $where not allowed');
      var roots = ['raw', 'body', 'category', 'src_ip', 'content_type', 'size', 'received_at', 'webhook_id'];
      var badk = Object.keys(f).filter(function (k) { return roots.indexOf(k.split('.')[0]) < 0; })[0];
      if (badk !== undefined) return bad("field '" + badk + "' not allowed");
      test = function (e) { return Object.keys(f).every(function (k) {
        var v = f[k], got = path(e, k);
        if (v && typeof v === 'object') return v.$ne !== undefined ? got !== v.$ne : v.$gt !== undefined ? got > v.$gt : v.$lt !== undefined ? got < v.$lt : v.$in ? v.$in.indexOf(got) >= 0 : false;
        return got === v; }); };
    } else {
      var terms = b.q.split(/\s+/).filter(Boolean).map(function (t) { return t.replace(/^"|"$/g, ''); });
      test = function (e) { return terms.every(function (t) { return e.raw.indexOf(t) >= 0; }); };
    }
    var cats = b.categories || [], whs = b.webhooks || [], scanned = 0;
    var hit = events.filter(function (e) {
      if (cats.length && cats.indexOf(e.category) < 0 && !whs.length) return false;
      if (whs.length && whs.indexOf(e.webhook_id) < 0 && cats.indexOf(e.category) < 0) return false;
      if (b.from !== undefined && e.t < b.from) return false;
      if (b.to !== undefined && e.t > b.to) return false;
      scanned++; return test(e);
    }).sort(function (a, c) { return a.t - c.t || (a.id < c.id ? -1 : 1); });
    if (b.sort !== 'asc') hit.reverse();
    var lim = b.limit || 50, page = hit.slice(off, off + lim), res = { events: page.map(out), scanned: scanned, truncated: false,
      total: hit.length, total_exact: !(b.mode === 'simple' && b.q.trim() && scanned > 250), next_cursor: off + lim < hit.length ? 'o' + (off + lim) : null };
    if (b.histogram) {
      var N = b.histogram.buckets, step = Math.ceil((b.to - b.from) / N), counts = [];
      for (var i = 0; i < N; i++) counts.push(0);
      hit.forEach(function (e) { counts[Math.min(N - 1, Math.floor((e.t - b.from) / step))]++; });
      res.histogram = { from: b.from, step_ms: step, counts: counts };
    }
    return json(200, res);
  }
  function saveQuery(b) {
    var bad = function (m) { return json(400, { error: 'invalid', message: m }); };
    var known = ['name', 'mode', 'q', 'sort', 'categories', 'webhooks', 'range'];
    if (!b || typeof b !== 'object' || Object.keys(b).some(function (k) { return known.indexOf(k) < 0; })) return bad('unknown field');
    if (typeof b.name !== 'string' || !b.name.length || b.name.length > 128) return bad('bad name');
    if ((b.mode !== 'simple' && b.mode !== 'nosql') || typeof b.q !== 'string' || b.q.length > 4096) return bad('bad query');
    if (b.sort !== undefined && b.sort !== 'asc' && b.sort !== 'desc') return bad('bad sort');
    if (badList(b.categories, function (c) { return CATS.indexOf(c) >= 0; }, 5) || badList(b.webhooks, isHex, 64)) return bad('bad scope');
    var r = b.range;
    if (!r || typeof r !== 'object') return bad('bad range');
    if (r.type === 'relative') { if (Object.keys(r).length !== 2 || !int(r.ms, 60000, 31536000000)) return bad('bad range'); }
    else if (r.type === 'absolute') { if (Object.keys(r).length !== 3 || !int(r.from, 0, 1e14) || !int(r.to, 0, 1e14) || r.from >= r.to) return bad('bad range'); }
    else return bad('bad range');
    var n = (seq++).toString(16), id = '65e000000000000000000000'.slice(0, 24 - n.length) + n;
    queries.unshift({ id: id, name: b.name, mode: b.mode, q: b.q, sort: b.sort || 'desc', categories: b.categories || [], webhooks: b.webhooks || [], range: r, created_at: new Date().toISOString() });
    return json(201, { id: id });
  }
  // D54 closure: strict keys, caps, ai_confidence only for kind ai, closed_at server-set. Lone surrogates stand in for invalid UTF-8.
  var DISP = ['true_positive', 'false_positive', 'benign', 'duplicate', 'test', 'other'], SEVS = ['informational', 'low', 'medium', 'high', 'critical'];
  function str(v, lo, hi) { return typeof v === 'string' && v.length >= lo && v.length <= hi && !/[\ud800-\udbff](?![\udc00-\udfff])|(^|[^\ud800-\udbff])[\udc00-\udfff]/.test(v); }
  function badClosure(c) {
    var known = ['closed_by_kind', 'closed_by', 'disposition', 'reasoning', 'severity', 'actions_taken', 'iocs', 'ticket_ref', 'ai_confidence'];
    if (!c || typeof c !== 'object' || Array.isArray(c)) return 'closure must be an object';
    if ('closed_at' in c) return 'closed_at is set by the server';
    var k = Object.keys(c).filter(function (x) { return known.indexOf(x) < 0; })[0]; if (k) return 'unknown field: ' + k;
    if (c.closed_by_kind !== undefined && c.closed_by_kind !== 'analyst' && c.closed_by_kind !== 'ai') return 'closed_by_kind must be analyst or ai'; // D63: every field optional
    if (c.closed_by !== undefined && !str(c.closed_by, 1, 128)) return 'closed_by must be 1..128 characters of valid UTF-8';
    if (c.disposition !== undefined && DISP.indexOf(c.disposition) < 0) return 'invalid disposition';
    if (c.reasoning !== undefined && !str(c.reasoning, 1, 8192)) return 'reasoning must be 1..8192 characters of valid UTF-8';
    if (c.severity !== undefined && SEVS.indexOf(c.severity) < 0) return 'invalid severity';
    if (c.actions_taken !== undefined && !str(c.actions_taken, 0, 4096)) return 'actions_taken must be at most 4096 characters of valid UTF-8';
    if (badList(c.iocs, function (s) { return str(s, 1, 512); }, 64)) return 'iocs: up to 64 strings of 1..512 characters';
    if (c.ticket_ref !== undefined && !str(c.ticket_ref, 0, 256)) return 'ticket_ref must be at most 256 characters of valid UTF-8';
    if (c.ai_confidence !== undefined && (c.closed_by_kind !== 'ai' || !int(c.ai_confidence, 0, 100))) return 'ai_confidence: integer 0..100, only when closed_by_kind is ai';
    return null;
  }
  function closeAlert(a, c, t) { a.status = 'closed'; a.closure = Object.assign({ closed_by_kind: 'analyst' }, c || {}, { closed_at: t || Date.now() }); } // D63 default kind
  function json(status, obj) { return new Response(JSON.stringify(obj), { status: status, headers: { 'Content-Type': 'application/json' } }); }
  function url(t, tr) { return (tr === 'websocket' ? 'wss' : 'https') + '://gaia:8080/hook/' + t; }
  function view(h) { return { id: h.id, name: h.name, description: h.description, category: h.category, alert_on_hit: h.alert_on_hit, email_on_alert: !!h.email_on_alert, email_to: h.email_to || '', transport: h.transport || 'post', url: url(h.token, h.transport), created_at: h.created_at, hit_count: h.hit_count, token_source: h.token_source || 'generated' }; }
  function tokenWhy(t) { // D71 token_validate_custom: format | encoding | weak, null = ok
    if (typeof t !== 'string' || t.length !== 43 || !/^[A-Za-z0-9_-]+$/.test(t)) return 'format';
    if ('AEIMQUYcgkosw048'.indexOf(t.charAt(42)) < 0) return 'encoding';
    return new Set(t.split('')).size < 16 ? 'weak' : null;
  }
  function rtoken() { var a = new Uint8Array(32); crypto.getRandomValues(a); var s = btoa(String.fromCharCode.apply(null, a)); return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function delay(v) { return new Promise(function (r) { setTimeout(function () { r(v); }, 120); }); }

  window.SIEM_MOCK_TOKEN_INDEX = { ok: true };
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
          body.description.length > 1024 || cats.indexOf(body.category) < 0 || typeof body.alert_on_hit !== 'boolean' ||
          (body.transport !== undefined && body.transport !== 'post' && body.transport !== 'websocket'))
        return delay(json(400, { error: 'invalid', message: 'Invalid webhook fields' }));
      var be0 = badEmail(body); if (be0) return delay(json(400, { error: 'invalid', message: be0 }));
      var ctok = body.token === undefined || body.token === '' ? '' : body.token, cwhy = ctok === '' ? null : tokenWhy(ctok);
      if (cwhy) return delay(json(400, { error: 'bad_token', reason: cwhy }));
      // D71: user tokens need the webhooks.token_unique index; the harness flips SIEM_MOCK_TOKEN_INDEX.ok to test the 503
      if (ctok && !window.SIEM_MOCK_TOKEN_INDEX.ok) return delay(json(503, { error: 'token_index_unavailable' }));
      if (ctok && hooks.some(function (x) { return x.token === ctok; })) return delay(json(409, { error: 'token_taken' }));
      var n = { id: '65a0000000000000000000' + (10 + seq++), name: body.name, description: body.description, category: body.category,
        alert_on_hit: body.alert_on_hit, email_on_alert: !!body.email_on_alert, email_to: body.email_to || '', transport: body.transport || 'post', token: ctok || rtoken(), token_source: ctok ? 'user' : 'generated', created_at: new Date().toISOString(), hit_count: 0 };
      hooks.unshift(n);
      return delay(json(201, { id: n.id, token: n.token, url: url(n.token, n.transport) }));
    }
    var m = /^\/api\/webhooks\/([0-9a-f]+)$/.exec(p);
    if (m && method === 'PATCH') { // M13: description, alert_on_hit, email_on_alert, email_to; the rest is immutable
      var ph = hooks.filter(function (x) { return x.id === m[1]; })[0], pb = body;
      if (!ph) return delay(json(404, { error: 'not_found', message: 'No such webhook' }));
      if (!pb || typeof pb !== 'object' || Array.isArray(pb) || !Object.keys(pb).length) return delay(json(400, { error: 'invalid', message: 'body must be a non-empty object' }));
      var pk = Object.keys(pb).filter(function (k) { return ['description', 'alert_on_hit', 'email_on_alert', 'email_to'].indexOf(k) < 0; })[0];
      if (pk) return delay(json(400, { error: 'invalid', message: pk + ' cannot be changed' }));
      if ((pb.description !== undefined && !str(pb.description, 0, 1024)) || (pb.alert_on_hit !== undefined && typeof pb.alert_on_hit !== 'boolean'))
        return delay(json(400, { error: 'invalid', message: 'Invalid webhook fields' }));
      var pe = badEmail(pb); if (pe) return delay(json(400, { error: 'invalid', message: pe }));
      Object.keys(pb).forEach(function (k) { ph[k] = pb[k]; });
      return delay(json(200, view(ph)));
    }
    if (m && method === 'DELETE') {
      var i = hooks.findIndex(function (x) { return x.id === m[1]; });
      if (i < 0) return delay(json(404, { error: 'not_found', message: 'No such webhook' }));
      hooks.splice(i, 1);
      rules.forEach(function (r) { r.sources = r.sources.filter(function (s) { return s !== m[1]; }); if (!r.sources.length) r.enabled = false; }); // D49 rules_drop_source
      return delay(new Response(null, { status: 204 }));
    }
    if (p === '/api/rules' && method === 'GET') return delay(json(200, rules));
    if (p === '/api/rules' && method === 'POST') {
      // D49: sources 1..256 known webhook ids; categories is gone
      if (body && 'categories' in body) return delay(json(400, { error: 'invalid', message: 'unknown field' }));
      var be1 = body && badEmail(body); if (be1) return delay(json(400, { error: 'invalid', message: be1 }));
      if (!body || !Array.isArray(body.sources) || !body.sources.length || body.sources.length > 256 || !body.sources.every(isHex))
        return delay(json(400, { error: 'invalid', message: 'sources must be 1..256 webhook ids' }));
      if (!body.sources.every(function (s) { return hooks.some(function (x) { return x.id === s; }); }))
        return delay(json(400, { error: 'unknown_source', message: 'unknown webhook id in sources' }));
      if (body.mode === 'basic') {
        var pr = body.present, ab = body.absent === undefined ? [] : body.absent, okT = function (t) { return typeof t === 'string' && t.length >= 1 && t.length <= 1024 && !/^\?+$/.test(t) && !/^\{[^}]*[^0-9a-fA-F ?}][^}]*\}/.test(t); };
        if (typeof body.name !== 'string' || !body.name || !Array.isArray(pr) || pr.length < 1 || pr.length > 16 || !Array.isArray(ab) || ab.length > 16)
          return delay(json(400, { error: 'invalid', message: 'basic rule needs 1..16 present and 0..16 absent strings' }));
        for (var ti = 0; ti < pr.length + ab.length; ti++) if (!okT(ti < pr.length ? pr[ti] : ab[ti - pr.length]))
          return delay(json(400, { error: 'invalid', message: (ti < pr.length ? 'present[' + ti : 'absent[' + (ti - pr.length)) + ']: bad pattern' }));
        var rb = { id: '65b0000000000000000000' + (10 + seq++), name: body.name, mode: 'basic', present: pr, absent: ab, sources: body.sources,
          enabled: body.enabled !== false, email_on_alert: !!body.email_on_alert, email_to: body.email_to || '', created_at: new Date().toISOString() };
        rules.unshift(rb); return delay(json(201, { id: rb.id }));
      }
      if (!body || typeof body.name !== 'string' || !body.name || ['simple', 'hex', 'nosql'].indexOf(body.mode) < 0 || typeof body.pattern !== 'string' || !body.pattern)
        return delay(json(400, { error: 'invalid', message: 'Invalid rule fields' }));
      if (body.mode === 'nosql' && /\$where/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'operator $where not allowed' }));
      if (body.mode === 'simple' && /^\{[^}]*[^0-9a-fA-F ?}][^}]*\}/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'bad hex pattern' }));
      if (body.mode === 'hex' && !/^\s*\{?\s*([0-9a-fA-F]{2}|\?\?)(\s+([0-9a-fA-F]{2}|\?\?))*\s*\}?\s*$/.test(body.pattern)) return delay(json(400, { error: 'invalid', message: 'bad hex pattern' }));
      if (body.mode !== 'nosql' && ((body.mode === 'hex' || body.pattern[0] === '{') ? !/[0-9a-fA-F]/.test(body.pattern) : /^\?+$/.test(body.pattern))) return delay(json(400, { error: 'invalid', message: 'pattern needs at least one literal byte' }));
      var r = { id: '65b0000000000000000000' + (10 + seq++), name: body.name, mode: body.mode, pattern: body.pattern, sources: body.sources,
        enabled: body.enabled !== false, email_on_alert: !!body.email_on_alert, email_to: body.email_to || '', created_at: new Date().toISOString() };
      rules.unshift(r); return delay(json(201, { id: r.id }));
    }
    var mr = /^\/api\/rules\/([0-9a-f]+)$/.exec(p);
    if (mr && method === 'PUT') { // D51: same validation as POST (run it, then move the result onto the old id)
      var old = rules.find(function (x) { return x.id === mr[1]; });
      if (!old) return delay(json(404, { error: 'not_found', message: 'No such rule' }));
      return window.SIEM_MOCK_FETCH('/api/rules', { method: 'POST', headers: h, body: opts.body }).then(function (res) {
        if (res.status !== 201) return res;
        var nr = rules.shift(), oi = rules.indexOf(old);
        if (oi < 0) return json(404, { error: 'not_found', message: 'No such rule' }); // deleted meanwhile
        nr.id = old.id; nr.created_at = old.created_at; nr.updated = new Date().toISOString(); rules[oi] = nr;
        return json(200, nr);
      });
    }
    if (mr && method === 'DELETE') {
      var ri = rules.findIndex(function (x) { return x.id === mr[1]; });
      if (ri < 0) return delay(json(404, { error: 'not_found', message: 'No such rule' }));
      rules.splice(ri, 1); return delay(new Response(null, { status: 204 }));
    }
    // D48: alerts keyed by rule_id; label = rule_name of the newest alert in the group. D52-D55: closure in place; groups/deletes see open alerts only.
    var inRange = function (a, f, t) { var ms = Date.parse(a.matched_at); return (f === undefined || ms >= f) && (t === undefined || ms <= t); };
    var isOpen = function (a) { return a.status !== 'closed'; };
    var msParam = function (k) { var v = u.searchParams.get(k); return v === null ? undefined : /^\d{1,16}$/.test(v) ? Number(v) : NaN; };
    if (p === '/api/alerts' && method === 'GET') {
      var all = u.searchParams.get('all') === '1', rq = u.searchParams.get('rules'), wq = u.searchParams.get('webhook_id') || u.searchParams.get('webhook'), ak = u.searchParams.get('kind'), rs = rq ? rq.split(',') : null, ws = wq ? [wq] : null; // server: webhook_id=<one id>&kind=hit|rule
      var st = u.searchParams.get('status') || 'open', dq = u.searchParams.get('disposition'), kq = u.searchParams.get('closed_by_kind'), cf = msParam('from'), ct = msParam('to');
      if (u.searchParams.has('webhooks') || (ak !== null && ak !== 'hit' && ak !== 'rule') || (rs && !rs.every(isHex)) || (ws && !ws.every(isHex))) return delay(json(400, { error: 'invalid', message: 'bad rules/webhooks' }));
      if (['open', 'closed', 'all'].indexOf(st) < 0) return delay(json(400, { error: 'invalid', message: 'status must be open, closed or all' }));
      if ((dq !== null && DISP.indexOf(dq) < 0) || (kq !== null && kq !== 'analyst' && kq !== 'ai')) return delay(json(400, { error: 'invalid', message: 'bad disposition or closed_by_kind' }));
      if (Number.isNaN(cf) || Number.isNaN(ct) || (cf !== undefined && ct !== undefined && cf > ct)) return delay(json(400, { error: 'invalid', message: 'bad from/to' }));
      var cl = st === 'closed' && (dq !== null || kq !== null || cf !== undefined || ct !== undefined);
      var res = alerts.filter(function (a) {
        if ((!all && !a.notify) || (rs && (a.kind === 'hit' || rs.indexOf(a.rule_id) < 0)) || (ws && ws.indexOf(a.webhook_id) < 0) || (ak && a.kind !== ak) || (st !== 'all' && (st === 'open') !== isOpen(a))) return false;
        var c = a.closure; if (!cl) return true;
        return (dq === null || c.disposition === dq) && (kq === null || c.closed_by_kind === kq) && (cf === undefined || c.closed_at >= cf) && (ct === undefined || c.closed_at <= ct);
      });
      if (st === 'closed') res.sort(function (x, y) { return y.closure.closed_at - x.closure.closed_at; });
      return delay(json(200, { alerts: res.map(function (a) { return Object.assign({ status: 'open' }, a); }) }));
    }
    if (p === '/api/archive/policy' && method === 'GET') return delay(json(200, { retention_days: 30 }));
    if (p === '/api/alerts/groups' && method === 'GET') {
      var gf = u.searchParams.get('from'), gt = u.searchParams.get('to'), gs = {};
      gf = gf === null ? undefined : Number(gf); gt = gt === null ? undefined : Number(gt);
      if ((gf !== undefined && !int(gf, 0, 8640000000000000)) || (gt !== undefined && !int(gt, 0, 8640000000000000)) || (gf !== undefined && gt !== undefined && gf >= gt))
        return delay(json(400, { error: 'invalid', message: 'bad from/to' }));
      alerts.forEach(function (a) {
        if (!isOpen(a) || !inRange(a, gf, gt)) return;
        var hk = a.kind === 'hit', gk = hk ? 'w' + a.webhook_id : a.rule_id, g = gs[gk], ms = Date.parse(a.matched_at);
        if (!g) g = gs[gk] = { kind: hk ? 'hit' : 'rule', rule_id: a.rule_id, webhook_id: a.webhook_id, rule_name: a.rule_name, count: 0, last: a.matched_at, t: ms };
        g.count++; if (ms > g.t) { g.t = ms; g.last = a.matched_at; g.rule_name = a.rule_name; }
      });
      return delay(json(200, Object.keys(gs).map(function (k) { return gs[k]; }).sort(function (x, y) { return y.t - x.t; })
        .map(function (g) {
          if (g.kind === 'hit') {
            var gh = hooks.find(function (h) { return h.id === g.webhook_id; });
            return { kind: 'hit', rule_id: null, rule_name: 'Endpoint hit', webhook_id: g.webhook_id, webhook_name: gh ? gh.name : '(deleted webhook)', count: g.count, last: g.last };
          }
          return { kind: 'rule', rule_id: g.rule_id, rule_name: g.rule_name, count: g.count, last: g.last };
        })));
    }
    var mg = /^\/api\/alerts\/([^/]+)$/.exec(p); // D66: one alert, list-item shape, closure when closed
    if (mg && method === 'GET') {
      if (!isHex(mg[1])) return delay(json(400, { error: 'invalid', message: 'bad alert id' }));
      var ga = alerts.find(function (x) { return x.id === mg[1]; });
      return delay(ga ? json(200, Object.assign({ status: 'open' }, ga)) : json(404, { error: 'not_found', message: 'not found' }));
    }
    var ma = /^\/api\/alerts\/([0-9a-f]{24})(\/close)?$/.exec(p);
    if (ma && (ma[2] ? method === 'POST' : method === 'DELETE')) {
      var ai = alerts.findIndex(function (x) { return x.id === ma[1]; });
      if (ai < 0) return delay(json(404, { error: 'not_found', message: 'not found' }));
      if (!isOpen(alerts[ai])) return delay(json(409, { error: 'already_closed', message: 'alert is closed; archived alerts cannot be changed' }));
      if (!ma[2]) { alerts.splice(ai, 1); return delay(new Response(null, { status: 204 })); }
      var cb1 = body === null || body === undefined ? {} : body; // D63: empty body or {} is fine
      var be = badClosure(cb1); if (be) return delay(json(400, { error: 'invalid', message: be }));
      closeAlert(alerts[ai], cb1); return delay(json(200, { closed: 1 }));
    }
    if (p === '/api/alerts/close' && method === 'POST') {
      var bc = body || {}, bad5 = function (m) { return delay(json(400, { error: 'invalid', message: m })); };
      if (typeof bc !== 'object' || Object.keys(bc).some(function (k) { return ['ids', 'rules', 'webhooks', 'closure'].indexOf(k) < 0; })) return bad5('unknown field');
      if ([bc.ids, bc.rules, bc.webhooks].filter(function (v) { return v !== undefined; }).length !== 1) return bad5('give exactly one of ids, rules or webhooks');
      if (badList(bc.ids, isHex, 1000) || badList(bc.rules, isHex, 256) || badList(bc.webhooks, isHex, 256) || (bc.ids || bc.rules || bc.webhooks).length === 0) return bad5('ids: 1..1000 ids, rules/webhooks: 1..256 ids');
      var be2 = bc.closure === undefined ? null : badClosure(bc.closure); if (be2) return bad5(be2);
      var nc = 0, ct = Date.now(); // one closed_at per request
      alerts.forEach(function (a) {
        var hit = bc.ids ? bc.ids.indexOf(a.id) >= 0 : bc.rules ? a.kind !== 'hit' && bc.rules.indexOf(a.rule_id) >= 0 : a.kind === 'hit' && bc.webhooks.indexOf(a.webhook_id) >= 0;
        if (isOpen(a) && hit) { closeAlert(a, bc.closure, ct); nc++; }
      });
      return delay(json(200, { closed: nc }));
    }
    if (p === '/api/notify/status' && method === 'GET') {
      var ns = Object.assign({}, notify); delete ns.last_test; return delay(json(200, ns));
    }
    if (p === '/api/notify/test' && method === 'POST') {
      // magic recipients: not-configured@example.test -> 503, smtp-fail@example.test -> 502
      var nb = body || {};
      if (typeof nb !== 'object' || Object.keys(nb).some(function (k) { return k !== 'to'; })) return delay(json(400, { error: 'invalid', message: 'unknown field' }));
      var nto = nb.to === undefined || nb.to === '' ? notify.default_to : nb.to;
      if (typeof nto !== 'string' || !okAddr(nto)) return delay(json(400, { error: 'invalid', message: 'to must be one address like name@example.com' }));
      if (!notify.configured || nto === 'not-configured@example.test') return delay(json(503, { error: 'not_configured', message: 'email is not configured on the server' }));
      if (Date.now() - notify.last_test < 10000) return delay(json(429, { error: 'rate_limited', message: 'one test email per 10 seconds' }));
      notify.last_test = Date.now();
      if (nto === 'smtp-fail@example.test') { notify.last_error = '535 auth failed (mock)'; return delay(json(502, { error: 'smtp_failed', detail: '535 auth failed (mock)' })); }
      notify.sent_last_day++; notify.cap_reached = notify.sent_last_day >= notify.max_per_day; notify.last_sent_at = new Date().toISOString(); notify.last_error = null;
      return delay(json(200, { ok: true, to: nto }));
    }
    if (p === '/api/alerts/delete' && method === 'POST') {
      var b = body || {}, rs2 = b.rules, bad4 = function (m) { return delay(json(400, { error: 'invalid', message: m })); };
      if (Object.keys(b).some(function (k) { return ['rules', 'from', 'to'].indexOf(k) < 0; })) return bad4('unknown field');
      if (badList(rs2, isHex, 256) || (rs2 && !rs2.length)) return bad4('rules must be 1..256 ids');
      if ((b.from !== undefined && !int(b.from, 0, 8640000000000000)) || (b.to !== undefined && !int(b.to, 0, 8640000000000000))) return bad4('bad from/to');
      if (!rs2 && b.from === undefined && b.to === undefined) return bad4('need rules, from or to');
      if (b.from !== undefined && b.to !== undefined && b.from >= b.to) return bad4('from must be < to');
      var n0 = alerts.length;
      alerts = alerts.filter(function (a) { return !(isOpen(a) && (!rs2 || rs2.indexOf(a.rule_id) >= 0) && inRange(a, b.from, b.to)); });
      return delay(json(200, { deleted: n0 - alerts.length }));
    }
    if (p === '/api/search' && method === 'POST') return delay(search(body));
    if (p === '/api/queries' && method === 'GET') return delay(json(200, queries.slice(0, 200)));
    if (p === '/api/queries' && method === 'POST') return delay(saveQuery(body));
    var mq = /^\/api\/queries\/([0-9a-f]{24})$/.exec(p);
    if (mq && method === 'DELETE') {
      var qi = queries.findIndex(function (x) { return x.id === mq[1]; });
      if (qi < 0) return delay(json(404, { error: 'not_found', message: 'No such query' }));
      queries.splice(qi, 1); return delay(new Response(null, { status: 204 }));
    }
    if (p === '/api/proctree' && method === 'GET') return delay(proctree(u.searchParams.get('event') || ''));
    var me = /^\/api\/events\/([0-9a-f]{24})$/.exec(p);
    if (me && method === 'GET') {
      var ev = events.filter(function (x) { return x.id === me[1]; })[0];
      return delay(ev ? json(200, out(ev)) : json(404, { error: 'not_found', message: 'Not found' }));
    }
    if (p === '/api/events' && method === 'GET') {
      var wh = u.searchParams.get('webhook');
      return delay(json(200, { events: events.filter(function (e) { return e.webhook_id === wh; }).sort(function (a, c) { return c.t - a.t; }).slice(0, 20).map(out) }));
    }
    return delay(json(404, { error: 'not_found', message: 'Not found' }));
  };
})();
