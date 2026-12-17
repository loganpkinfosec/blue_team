/* schemas.js — D68 schema registry in the browser (M15): load, validate, cond eval, detect, assemble.
 * The same files drive siemd (server/src/schema.c). Cond semantics must stay identical to the C evaluator:
 *   all / any / not / {path, exists} / {path, eq} / {path, in} / {path, type}.
 * Paths are dot-separated inside the event body; a numeric segment indexes an array. Nothing here uses innerHTML or
 * eval: schema files and event bodies are untrusted data. */
(function () {
  'use strict';
  var FORMAT = 1, MAX_SCHEMAS = 32, MAX_FILE = 256 * 1024, COND_DEPTH = 16, IN_MAX = 256, PATH_MAX = 256, SEG_MAX = 16;
  var STR_MAX = 1024, MAX_CONDS = 4096, MAX_ACT = 16, MAX_ICONS = 64, MAX_SUMMARY = 32, MAX_DETAIL = 16, MAX_IDXPATHS = 16; // schema.c SC_*
  var ICONS = ['shell', 'interpreter', 'network', 'system', 'kernel', 'container', 'package', 'editor', 'unknown'];
  var TYPES = ['string', 'number', 'array', 'object', 'bool', 'null'];
  var ARGV_MAX = 65536;                           // assembler cap: argv elements per exec
  var ARGV_BUDGET = 1 << 20;                      // assembler cap: argv elements per assemble() (all execs, argv + exec_argv)
  var PARTS_WINDOW_MS = 600000;                   // exec parts more than 10 min apart are different execs (seq resets on reload)
  var LATE_SCAN = 8;                              // older open execs of a group searched for a late part
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  var isObj = function (v) { return v !== null && typeof v === 'object' && !Array.isArray(v); };
  var IDX = /^(0|[1-9][0-9]{0,8})$/;              // canonical array index segment

  /* ---------- paths ---------- */
  var ENC = new TextEncoder();
  function u8len(s) { return ENC.encode(s).length; }
  /* README "Paths" / schema.c path_compile: 1..256 bytes, 1..16 segments, each non-empty, no control byte (0x00-0x1f,
   * 0x7f), not starting with '$'; a digits-only segment is an array index: no leading zero, at most 9 digits. */
  /* Why a path is rejected (null when valid); wording follows schema.c so siemd and the console agree. */
  function pathWhy(p) {
    if (typeof p !== 'string') return 'must be a string path';
    if (!p.length || u8len(p) > PATH_MAX || p.indexOf('\u0000') >= 0) return 'path must be 1..' + PATH_MAX + ' bytes';
    var s = p.split('.');
    for (var i = 0; i < s.length; i++) {
      if (!s[i].length) return "empty path segment in '" + p.slice(0, 64) + "'";
      if (i >= SEG_MAX) return 'path has more than ' + SEG_MAX + ' segments';
      if (s[i].charAt(0) === '$') return "path segment starts with '$'";
      if (/[\u0001-\u001f\u007f]/.test(s[i])) return 'control byte in path';
      if (/^[0-9]+$/.test(s[i]) && !IDX.test(s[i])) return "bad array index '" + s[i].slice(0, 16) + "'";
    }
    return null;
  }
  function pathOk(p) { return pathWhy(p) === null; }
  function safeKey(k) { return String(k).slice(0, 40).replace(/[^\x20-\x7e]|'/g, '?'); }
  /* Resolve a path. Returns {v} when found (v may be null), undefined when missing. Arrays take only canonical
   * index segments (BSON arrays are documents keyed "0","1",...), objects only own keys. */
  function get(body, p) {
    var s = p.split('.'), v = body;
    for (var i = 0; i < s.length; i++) {
      if (Array.isArray(v)) { if (!IDX.test(s[i]) || +s[i] >= v.length) return undefined; v = v[+s[i]]; }
      else if (isObj(v)) { if (!has(v, s[i])) return undefined; v = v[s[i]]; }
      else return undefined;
    }
    return { v: v };
  }
  function val(body, p) { var r = p ? get(body, p) : undefined; return r ? r.v : undefined; }
  function typeOf(v) {
    if (v === null) return 'null';
    if (Array.isArray(v)) return 'array';
    if (typeof v === 'boolean') return 'bool';
    if (typeof v === 'number') return 'number';
    if (typeof v === 'string') return 'string';
    return 'object';
  }
  function scalar(v) { return v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && isFinite(v)); }
  // eq: string~string, number~number (by value), bool~bool, null~null; anything else is unequal.
  function same(a, b) { return a === null ? b === null : (typeof a === typeof b && a === b); }

  /* ---------- cond ---------- */
  /* condErr(c, depth, cnt): null when c is a valid cond. depth: the top cond is 1; cnt.n counts cond objects per file. */
  function scalarErr(v) {
    if (typeof v === 'string') return u8len(v) > STR_MAX || v.indexOf('\u0000') >= 0 ? 'string value too long or has NUL' : null;
    return scalar(v) ? null : 'value must be a string, number, bool or null';
  }
  function condErr(c, depth, cnt) {
    cnt = cnt || { n: 0 };
    if (depth > COND_DEPTH) return 'cond nested deeper than ' + COND_DEPTH;
    if (!isObj(c)) return 'cond must be an object';
    if (++cnt.n > MAX_CONDS) return 'more than ' + MAX_CONDS + ' cond nodes';
    var k = Object.keys(c), i, e;
    if (has(c, 'all') || has(c, 'any')) {
      var op = has(c, 'all') ? 'all' : 'any', a = c[op];
      if (k.length !== 1) return "'" + op + "' must be the only key";
      if (!Array.isArray(a) || !a.length || a.length > IN_MAX) return op + ' must be an array of 1..' + IN_MAX + ' conds';
      for (i = 0; i < a.length; i++) { e = condErr(a[i], depth + 1, cnt); if (e) return e; }
      return null;
    }
    if (has(c, 'not')) return k.length !== 1 ? "'not' must be the only key" : condErr(c.not, depth + 1, cnt);
    if (typeof c.path !== 'string') return 'cond needs all, any, not or a string path';
    if (k.length !== 2) return 'a path cond takes exactly one of exists, eq, in, type';
    var pw = pathWhy(c.path); if (pw) return pw;
    if (has(c, 'exists')) return typeof c.exists === 'boolean' ? null : 'exists: must be a bool';
    if (has(c, 'eq')) return scalarErr(c.eq);
    if (has(c, 'in')) {
      if (!Array.isArray(c['in']) || !c['in'].length || c['in'].length > IN_MAX) return 'in must be an array of 1..' + IN_MAX + ' values';
      for (i = 0; i < c['in'].length; i++) { e = scalarErr(c['in'][i]); if (e) return 'in[' + i + ']: ' + e; }
      return null;
    }
    if (has(c, 'type')) return TYPES.indexOf(c.type) >= 0 ? null : 'type: must be ' + TYPES.join('|');
    return "unknown key '" + safeKey(k.filter(function (x) { return x !== 'path'; })[0]) + "'";
  }
  /* Conds are validated at load, so eval trusts their shape; depth is still capped. */
  function evalCond(c, body, depth) {
    depth = depth || 0;
    if (depth > COND_DEPTH || !isObj(c)) return false;
    var i;
    if (c.all) { for (i = 0; i < c.all.length; i++) if (!evalCond(c.all[i], body, depth + 1)) return false; return true; }
    if (c.any) { for (i = 0; i < c.any.length; i++) if (evalCond(c.any[i], body, depth + 1)) return true; return false; }
    if (has(c, 'not')) return !evalCond(c.not, body, depth + 1);
    var r = get(body, c.path);
    if (has(c, 'exists')) return !!r === c.exists;
    if (!r) return false;
    if (has(c, 'eq')) return same(c.eq, r.v);
    if (has(c, 'in')) { for (i = 0; i < c['in'].length; i++) if (same(c['in'][i], r.v)) return true; return false; }
    if (has(c, 'type')) return typeOf(r.v) === c.type;
    return false;
  }

  /* ---------- validation: mirrors schema.c parse_schema rule for rule (web/schemas/README.md is the spec) ----------
   * JSON null counts as "missing" wherever schema.c uses is_null (optional objects and optional paths). Unknown keys
   * anywhere make the file invalid. Duplicate keys are rejected by parseStrict before validate, as schema.c does. */
  var K_TOP = ['format_version', 'id', 'version', 'os', 'label', 'enabled', 'description', 'detect', 'event_type', 'host', 'process', 'activity', 'icons', 'index_paths'];
  var K_PROC = ['model', 'exec_match', 'parts', 'chain', 'node', 'exec', 'parent_link'];
  var K_NODE = ['key', 'pid', 'ppid', 'name', 'image', 'user', 'uid', 'euid', 'auid'];
  var K_EXEC = ['time', 'time_unit', 'filename', 'syscall', 'argv', 'exec_argv', 'result', 'result_image', 'result_detail'];
  var UNITS = ['ns', 'us', 'ms', 's'];
  var nul = function (o, k) { return !has(o, k) || o[k] === null; };
  function Vd(file) { this.file = file; this.errs = []; this.cnt = { n: 0 }; }
  Vd.prototype.err = function (m) { this.errs.push(this.file + ': ' + m); return false; };
  Vd.prototype.keys = function (o, where, allowed) {
    if (!isObj(o)) return this.err(where + ': must be an object');
    var k = Object.keys(o);
    for (var i = 0; i < k.length; i++) if (allowed.indexOf(k[i]) < 0) return this.err(where + ": unknown key '" + safeKey(k[i]) + "'");
    return true;
  };
  Vd.prototype.path = function (o, k, where, required) {
    if (nul(o, k)) return required ? this.err(where + '.' + k + ': required path') : true;
    if (typeof o[k] !== 'string') return this.err(where + '.' + k + ': must be a string path');
    var pw = pathWhy(o[k]); return !pw || this.err(where + '.' + k + ': ' + pw);
  };
  Vd.prototype.str = function (o, k, where, required, max, ident) {
    if (!has(o, k)) return required ? this.err(where + '.' + k + ': required') : true;
    var x = o[k];
    if (typeof x !== 'string') return this.err(where + '.' + k + ': must be a string');
    if (!x.length || u8len(x) > max || x.indexOf('\u0000') >= 0) return this.err(where + '.' + k + ': must be 1..' + max + ' bytes');
    if (ident && !/^[a-z0-9_-]+$/.test(x)) return this.err(where + '.' + k + ': only a-z 0-9 - _ allowed');
    return true;
  };
  Vd.prototype.int = function (o, k, where, lo, hi) {
    var x = o[k];
    if (!has(o, k)) return this.err(where + '.' + k + ': required');
    return (typeof x === 'number' && Math.floor(x) === x && x >= lo && x <= hi) || this.err(where + '.' + k + ': must be an integer ' + lo + '..' + hi);
  };
  Vd.prototype.oneOf = function (o, k, where, words, required) {
    if (nul(o, k)) return required ? this.err(where + '.' + k + ': required') : true;
    return words.indexOf(o[k]) >= 0 || this.err(where + '.' + k + ': not an allowed value');
  };
  Vd.prototype.cond = function (o, k, where) {
    var e = condErr(has(o, k) ? o[k] : undefined, 1, this.cnt);
    return !e || this.err(where + ': ' + e);
  };
  Vd.prototype.paths = function (o, k, where, max, uniq) {
    if (nul(o, k)) return true;
    var x = o[k];
    if (!Array.isArray(x) || x.length > max) return this.err(where + '.' + k + ': must be an array of at most ' + max + ' paths');
    for (var i = 0; i < x.length; i++) {
      if (typeof x[i] !== 'string') return this.err(where + '.' + k + '[' + i + ']: must be a string path');
      var pw2 = pathWhy(x[i]); if (pw2) return this.err(where + '.' + k + '[' + i + ']: ' + pw2);
      if (uniq && x.indexOf(x[i]) < i) return this.err(where + '.' + k + '[' + i + ']: duplicate path');
    }
    return true;
  };
  /* An optional argv-shaped object {path (required), index, join} (process.exec.argv and .exec_argv; schema.c argv_spec). */
  Vd.prototype.argvSpec = function (o, k) {
    if (nul(o, k)) return true;
    var w = 'process.exec.' + k;
    return this.keys(o[k], w, ['path', 'index', 'join']) && this.path(o[k], 'path', w, true) && this.path(o[k], 'index', w, false)
      && this.oneOf(o[k], 'join', w, ['continue_last', 'none'], false);
  };
  function vProcess(v, p) {
    var W = 'process';
    if (!v.keys(p, W, K_PROC) || !v.oneOf(p, 'model', W, ['chain', 'parent_link'], true) || !v.cond(p, 'exec_match', 'process.exec_match')) return false;
    if (!nul(p, 'parts')) {
      if (!v.keys(p.parts, 'process.parts', ['group', 'index', 'complete']) || !v.path(p.parts, 'group', 'process.parts', true)
        || !v.path(p.parts, 'index', 'process.parts', false)) return false;
      if (!nul(p.parts, 'complete') && !v.cond(p.parts, 'complete', 'process.parts.complete')) return false;
    }
    if (p.model === 'chain' && nul(p, 'chain')) return v.err('process.chain: required for model chain');
    if (!nul(p, 'chain') && (!v.keys(p.chain, 'process.chain', ['path', 'depth', 'order', 'root_reached']) || !v.path(p.chain, 'path', 'process.chain', true)
      || !v.path(p.chain, 'depth', 'process.chain', false) || !v.oneOf(p.chain, 'order', 'process.chain', ['self_first', 'root_first'], false)
      || !v.path(p.chain, 'root_reached', 'process.chain', false))) return false;
    if (!v.keys(has(p, 'node') ? p.node : undefined, 'process.node', K_NODE)) return false;
    for (var i = 0; i < K_NODE.length; i++) if (!v.path(p.node, K_NODE[i], 'process.node', i === 0)) return false;
    if (!nul(p, 'exec')) {
      var ex = p.exec, EW = 'process.exec';
      if (!v.keys(ex, EW, K_EXEC) || !v.path(ex, 'time', EW, false) || !v.oneOf(ex, 'time_unit', EW, UNITS, false)
        || !v.path(ex, 'filename', EW, false) || !v.path(ex, 'syscall', EW, false) || !v.path(ex, 'result', EW, false)
        || !v.path(ex, 'result_image', EW, false)) return false;
      if (!v.argvSpec(ex, 'argv') || !v.argvSpec(ex, 'exec_argv')) return false;  // schema.c argv_spec: same shape for both
      if (!v.paths(ex, 'result_detail', EW, MAX_DETAIL, true)) return false;
    }
    if (p.model === 'parent_link' && nul(p, 'parent_link')) return v.err('process.parent_link: required for model parent_link');
    if (!nul(p, 'parent_link') && (!v.keys(p.parent_link, 'process.parent_link', ['key', 'parent_key'])
      || !v.path(p.parent_link, 'key', 'process.parent_link', true) || !v.path(p.parent_link, 'parent_key', 'process.parent_link', true))) return false;
    return true;
  }
  /* validate(schema, file) -> [] when valid, else the first error (schema.c stops at the first one too). */
  function validate(s, file) {
    var v = new Vd(file || 'schema'), W = 'schema', i, j;
    (function () {
      if (!v.keys(s, W, K_TOP) || !v.int(s, 'format_version', W, FORMAT, FORMAT) || !v.str(s, 'id', W, true, 64, true)
        || !v.int(s, 'version', W, 1, 2147483647) || !v.str(s, 'os', W, true, 32, true) || !v.str(s, 'label', W, true, 128, false)
        || !v.str(s, 'description', W, false, 4096, false)) return;
      if (typeof s.enabled !== 'boolean') return v.err('schema.enabled: required bool');
      if (!v.cond(s, 'detect', 'detect') || !v.path(s, 'event_type', W, true) || !v.path(s, 'host', W, false)) return;
      if (!nul(s, 'process') && !vProcess(v, s.process)) return;
      if (!nul(s, 'activity')) {
        if (!Array.isArray(s.activity) || s.activity.length > MAX_ACT) return v.err('activity: must be an array of at most ' + MAX_ACT);
        for (i = 0; i < s.activity.length; i++) {
          var a = s.activity[i], w = 'activity[' + i + ']';
          if (!v.keys(a, w, ['kind', 'match', 'key', 'time', 'time_unit', 'summary']) || !v.str(a, 'kind', w, true, 32, true) || !v.cond(a, 'match', w + '.match')
            || !v.path(a, 'key', w, true) || !v.path(a, 'time', w, false) || !v.oneOf(a, 'time_unit', w, UNITS, false)
            || !v.paths(a, 'summary', w, MAX_SUMMARY, false)) return;
          for (j = 0; j < i; j++) if (s.activity[j].kind === a.kind) return v.err(w + ".kind: duplicate kind '" + a.kind + "'");
        }
      }
      if (!nul(s, 'icons')) {
        if (!Array.isArray(s.icons) || s.icons.length > MAX_ICONS) return v.err('icons: must be an array of at most ' + MAX_ICONS);
        for (i = 0; i < s.icons.length; i++) {
          var r = s.icons[i], iw = 'icons[' + i + ']', ww = iw + '.when';
          if (!v.keys(r, iw, ['when', 'icon']) || !v.oneOf(r, 'icon', iw, ICONS, true)) return;
          if (!v.keys(has(r, 'when') ? r.when : undefined, ww, ['field', 'basename_in', 'prefix_in']) || !v.oneOf(r.when, 'field', ww, K_NODE, true)) return;
          var bi = has(r.when, 'basename_in'), pi = has(r.when, 'prefix_in');
          if (bi === pi) return v.err(ww + ': exactly one of basename_in, prefix_in');
          var l = r.when[bi ? 'basename_in' : 'prefix_in'], lw = ww + '.' + (bi ? 'basename_in' : 'prefix_in');
          if (!Array.isArray(l) || !l.length || l.length > IN_MAX) return v.err(lw + ': must be an array of 1..' + IN_MAX + ' strings');
          for (j = 0; j < l.length; j++)
            if (typeof l[j] !== 'string' || !l[j].length || u8len(l[j]) > PATH_MAX || l[j].indexOf('\u0000') >= 0) return v.err(lw + '[' + j + ']: must be a string of 1..' + PATH_MAX + ' bytes');
        }
      }
      v.paths(s, 'index_paths', W, MAX_IDXPATHS, true);
    })();
    return v.errs;
  }
  /* index.json (README "index.json"): exactly one key, schemas: at most 32 unique names of 6..64 bytes of
   * [A-Za-z0-9._-], not starting with '.', ending in .json, not index.json. Anything else rejects the whole set. */
  function indexErr(idx) {
    if (!isObj(idx) || Object.keys(idx).length !== 1 || !Array.isArray(idx.schemas)) return 'index.json: needs exactly {"schemas":[...]}';
    if (idx.schemas.length > MAX_SCHEMAS) return 'index.json: more than ' + MAX_SCHEMAS + ' schemas';
    for (var i = 0; i < idx.schemas.length; i++) {
      var f = idx.schemas[i];
      if (typeof f !== 'string' || f.length < 6 || f.length > 64 || f.charAt(0) === '.' || !/^[A-Za-z0-9._-]+\.json$/.test(f) || f === 'index.json')
        return 'index.json: bad file name ' + JSON.stringify(f);
      if (idx.schemas.indexOf(f) < i) return 'index.json: duplicate file name ' + JSON.stringify(f);
    }
    return null;
  }

  /* ---------- registry ---------- */
  var reg = { list: [], byId: Object.create(null), ready: null, errors: [] };
  /* JSON.parse keeps the last of duplicate keys; siemd's parser rejects the file, so the browser does too. */
  function parseStrict(t) {
    var o = JSON.parse(t), st = [], i = 0, n = t.length, c, j, top, key;
    while (i < n) {
      c = t.charAt(i);
      if (c === '"') {
        for (j = i + 1; t.charAt(j) !== '"'; j++) if (t.charAt(j) === '\\') j++;
        top = st[st.length - 1];
        if (top && top.o && top.k) {
          key = JSON.parse(t.slice(i, j + 1));
          if (has(top.s, key)) throw new SyntaxError('duplicate key ' + JSON.stringify(key.slice(0, 40)));
          top.s[key] = 1; top.k = false;
        }
        i = j + 1; continue;
      }
      if (c === '{') st.push({ o: true, k: true, s: Object.create(null) });
      else if (c === '[') st.push({ o: false });
      else if (c === '}' || c === ']') st.pop();
      else if (c === ',' && (top = st[st.length - 1]) && top.o) top.k = true;
      i++;
    }
    return o;
  }
  function fetchJson(url) {
    return window.fetch(url, { credentials: 'same-origin', cache: 'no-cache' }).then(function (r) {
      if (!r.ok) throw new Error(url + ': HTTP ' + r.status);
      return r.text();
    }).then(function (t) {
      if (u8len(t) > MAX_FILE) throw new Error(url + ': larger than ' + MAX_FILE + ' bytes');
      try { return parseStrict(t); } catch (e) { throw new Error(url + ": not valid JSON (" + e.message + ")"); }
    });
  }
  function warn(m) { reg.errors.push(m); if (window.console) console.warn('schemas: ' + m); }
  function load(base) {
    base = base || '/schemas/'; reg.errors = [];
    reg.ready = fetchJson(base + 'index.json').then(function (idx) {
      var ie = indexErr(idx); if (ie) throw new Error(ie);  // a malformed index rejects the whole set, as in siemd
      var files = idx.schemas;
      return Promise.all(files.map(function (f) {
        return fetchJson(base + f).then(function (s) { return { f: f, s: s }; }, function (e) { warn(f + ': ' + e.message); return null; });
      }));
    }).then(function (got) {
      var list = [], byId = Object.create(null);
      got.forEach(function (g) {
        if (!g) return;
        var errs = validate(g.s, g.f);
        if (!errs.length && byId[g.s.id]) errs = [g.f + ': duplicate id ' + g.s.id];
        if (errs.length) { errs.forEach(warn); warn(g.f + ': skipped'); return; }
        byId[g.s.id] = g.s; list.push(g.s);
      });
      reg.list = list; reg.byId = byId;
      return list;
    }).catch(function (e) { warn(e.message || String(e)); reg.list = []; reg.byId = Object.create(null); return []; });
    return reg.ready;
  }
  function byId(id) { var s = typeof id === 'string' && has(reg.byId, id) ? reg.byId[id] : null; return s && s.enabled ? s : null; }
  function detect(body) {
    if (!isObj(body)) return null;
    for (var i = 0; i < reg.list.length; i++) if (reg.list[i].enabled && evalCond(reg.list[i].detect, body)) return reg.list[i];
    return null;
  }
  /* Schema for an event row: the server's "schema" field when present (D69), else browser detection. */
  function forEvent(e) {
    if (!e || !isObj(e.body)) return null;
    if (typeof e.schema === 'string') return byId(e.schema);
    if (e.schema === null) return null;            // server ran detection: unknown
    return detect(e.body);
  }
  function hasProcess(s) { return !!(s && isObj(s.process)); }
  function isExec(s, body) { return hasProcess(s) && evalCond(s.process.exec_match, body); }
  function activityKind(s, body) {
    var a = s && Array.isArray(s.activity) ? s.activity : [];
    for (var i = 0; i < a.length; i++) if (evalCond(a[i].match, body)) return a[i];
    return null;
  }
  /* The tree button shows when the schema has a process model and the line is an exec or activity line (D70). */
  function treeable(s, body) { return hasProcess(s) && isObj(body) && (isExec(s, body) || !!activityKind(s, body)); }

  /* ---------- assembler ---------- */
  function keyStr(v) { return typeof v === 'string' ? (v.indexOf('\u0000') < 0 ? v : null) : typeof v === 'number' && isFinite(v) ? String(v) : null; } // a key with U+0000 counts as missing: proctree's own item keys start with it
  function num(v) { return typeof v === 'number' && isFinite(v) ? v : null; }
  function recvMs(e) { var t = typeof e.received_at === 'number' ? e.received_at : Date.parse(e.received_at); return isFinite(t) ? t : 0; }
  function basename(p) { p = String(p); var i = p.lastIndexOf('/'); return i >= 0 ? p.slice(i + 1) : p; }
  /* argv chunks: line.argv[j] goes to argv[index + j] (no index: after the previous line's last element). With join
   * "continue_last" a line's first element continues element index of the previous line (README process.exec.argv).
   * Hostile input: an index may not jump past the current length + 1 (one missing slot shows as null), and every new
   * element spends one unit of the assemble()-wide budget `bud`; either limit marks the argv gap:true and stops the
   * join for that exec. Returns null when no line carries the argv, else {argv: [...], gap: bool}. */
  function joinArgv(lines, spec, bud) {
    if (!spec) return null;
    var out = [], seen = false, gap = false, li, j;
    for (li = 0; li < lines.length && !gap; li++) {
      var b = lines[li], a = val(b, spec.path); if (!Array.isArray(a)) continue;
      var base = spec.index ? num(val(b, spec.index)) : out.length;
      if (base === null || base < 0 || Math.floor(base) !== base) continue;
      seen = true;
      if (base > out.length + 1) { gap = true; break; }
      if (base === out.length + 1) { if (bud.n < 1) { gap = true; break; } out.push(null); bud.n--; } // gap: a missing part
      for (j = 0; j < a.length; j++) {
        var s = typeof a[j] === 'string' ? a[j] : a[j] === null ? '' : JSON.stringify(a[j]), k = base + j;
        if (k < out.length) { out[k] = j === 0 && out[k] !== null && spec.join === 'continue_last' ? out[k] + s : s; continue; }
        if (k >= ARGV_MAX || bud.n < 1) { gap = true; break; }
        out.push(s); bud.n--;
      }
    }
    return seen ? { argv: out, gap: gap } : null;
  }
  /* Neutral exec state text: result true/false/null plus the schema's detail fields. No verdicts. */
  function resultText(x) {
    if (!x.complete && x.result === undefined) return 'incomplete (result line missing)';
    var t = x.result === true ? 'started' : x.result === false ? 'not started' : x.result === null ? 'result unknown' : 'result: ' + JSON.stringify(x.result);
    var words = [], flags = [];
    Object.keys(x.detail).forEach(function (k) {
      var v = x.detail[k];
      if (typeof v === 'string' && v.length <= 64) words.push(v);
      else if (v === true && !/_match$/.test(k)) flags.push(k.replace(/_/g, ' '));
    });
    if (words.length) t += ' (' + words.join(', ') + ')';
    if (flags.length) t += ' · ' + flags.join(' · ');
    return t;
  }
  function argvEq(a, b) { if (!a || !b || a.length !== b.length) return false; for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
  /* Activity order: by schema time, items without a time last; then receive time, then id (total and deterministic). */
  function actCmp(a, b) {
    var an = a.time === null, bn = b.time === null;
    if (an !== bn) return an ? 1 : -1;
    if (!an && a.time !== b.time) return a.time < b.time ? -1 : 1;
    return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  }

  /* assemble(schema, response) -> {schema, focus, nodes: {key: node}, roots: [key], execs: [...], activity counts,
   *   flags: {truncated, host_scoped, root_reached, incomplete_focus}}. Hostile input: every value type-checked. */
  function assemble(s, resp) {
    var P = s.process, N = P.node, X = P.exec || {}, parts = P.parts || null, ch = P.chain || null;
    var selfKey = P.model === 'parent_link' && P.parent_link ? P.parent_link.key : N.key;  // schema.c SCHEMA_P_SELF_KEY
    var evs = (resp && Array.isArray(resp.events) ? resp.events : []).filter(function (e) { return isObj(e) && isObj(e.body) && typeof e.id === 'string'; })
      .map(function (e) { return { id: e.id, t: recvMs(e), body: e.body }; })
      .sort(function (a, b) { return a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); });
    var nodes = Object.create(null), execs = [], groups = Object.create(null), orphans = 0, actKinds = Array.isArray(s.activity) ? s.activity : [];
    var node = function (k) {
      if (!nodes[k]) nodes[k] = { key: k, fields: {}, seenAt: -1, parent: null, children: [], execs: [], activity: Object.create(null), observed: false };
      return nodes[k];
    };
    // 1. group exec parts: same group value (per host). Each exec of a group keeps its own part-index set. A line joins
    //    the group's newest exec unless that exec already has its index; then it is a late part of an older open exec
    //    lacking that index, else a new exec when the newest is complete (seq reused after a reload), else a duplicate
    //    (ignored, counted). A gap over PARTS_WINDOW_MS always starts a new exec.
    var dupParts = 0, bud = { n: ARGV_BUDGET };
    evs.forEach(function (e) {
      var b = e.body;
      if (!evalCond(P.exec_match, b)) {
        var a = activityKind(s, b); if (!a) return;
        var k = keyStr(val(b, a.key)); if (k === null) { orphans++; return; }
        var nd = node(k), list = nd.activity[a.kind] || (nd.activity[a.kind] = []);
        list.push({ id: e.id, t: e.t, time: a.time ? num(val(b, a.time)) : null, unit: a.time_unit || X.time_unit || 'ns', body: b,
          summary: (a.summary || []).map(function (p) { var v = val(b, p); return [p, v]; }).filter(function (x) { return x[1] !== undefined; }) });
        return;
      }
      var g = parts ? keyStr(val(b, parts.group)) : null, ix = parts ? num(val(b, parts.index)) : 0, x = null, gl = null, i;
      var done = !!(parts && parts.complete && evalCond(parts.complete, b));
      if (g !== null) {
        if (s.host) { var hv = keyStr(val(b, s.host)); g = (hv === null ? '' : hv) + '\u0000' + g; }  // seq is per host
        gl = groups[g] || (groups[g] = []);
        while (gl.length && e.t - gl[0].last > PARTS_WINDOW_MS) gl.shift();      // closed: too old to take more parts
        var nw = gl[gl.length - 1];
        if (nw && (ix === null || !nw.idx[ix])) x = nw;
        else if (nw) {
          for (i = gl.length - 2; i >= Math.max(0, gl.length - 1 - LATE_SCAN) && !x; i--) if (!gl[i].done && !gl[i].idx[ix]) x = gl[i];
          if (!x && !nw.done) { dupParts++; return; }
        }
      }
      if (!x) {
        x = { group: g, idx: Object.create(null), lines: [], last: e.t, done: false }; execs.push(x);
        if (gl) { gl.push(x); if (gl.length > LATE_SCAN + 1) gl.shift(); }
      }
      x.idx[ix === null ? 'x' + x.lines.length : ix] = true; x.lines.push({ ix: ix === null ? x.lines.length : ix, e: e });
      if (e.t > x.last) x.last = e.t;
      if (done) x.done = true;
    });
    // 2. per exec: ordered lines, argv, chain, result
    execs.forEach(function (x) {
      x.lines.sort(function (a, b) { return a.ix - b.ix || a.e.t - b.e.t; });
      var bodies = x.lines.map(function (l) { return l.e.body; }), first = bodies[0];
      x.ids = x.lines.map(function (l) { return l.e.id; });
      x.t = x.lines[0].e.t;
      x.time = X.time ? num(val(first, X.time)) : null;
      x.filename = X.filename ? val(first, X.filename) : undefined;
      x.syscall = X.syscall ? val(first, X.syscall) : undefined;
      var av = joinArgv(bodies, X.argv, bud), ev = joinArgv(bodies, X.exec_argv, bud);
      x.argv = av ? av.argv : null; x.exec_argv = ev ? ev.argv : null; x.argv_gap = !!(av && av.gap) || !!(ev && ev.gap);
      x.complete = parts ? bodies.some(function (b) { return evalCond(parts.complete, b); }) : true;
      x.detail = {}; x.result = undefined; x.result_image = undefined; x.self = null; x.chain = null; x.root_reached = undefined;
      bodies.forEach(function (b) {
        if (X.result) { var r = get(b, X.result); if (r && x.result === undefined) x.result = r.v; }
        // the image the process runs after the exec: only from a line that says the exec started
        if (X.result_image && x.result_image === undefined && (!X.result || val(b, X.result) === true)) {
          var ri = val(b, X.result_image); if (typeof ri === 'string' && ri) x.result_image = ri;
        }
        (X.result_detail || []).forEach(function (p) { var r = get(b, p); if (r && scalar(r.v)) x.detail[p] = r.v; });
        if (x.self === null) x.self = keyStr(val(b, selfKey));
        if (ch) {
          var c = val(b, ch.path); if (Array.isArray(c) && c.length) x.chain = (x.chain || []).concat(c);
          if (ch.root_reached) { var rr = val(b, ch.root_reached); if (typeof rr === 'boolean') x.root_reached = rr; }
        }
      });
      x.argv_differs = !!(x.exec_argv && x.argv && !argvEq(x.argv, x.exec_argv));
      x.state = resultText(x);
    });
    // 3. nodes from chains: element depth d's parent is depth d+1. The first observed parent wins (later reparenting
    //    to a subreaper is not lineage); a link that would make a cycle is dropped. c is always a root when linked, so
    //    the link is a cycle exactly when p is already in c's tree: a union-find over the trees answers that in ~O(1).
    var uf = Object.create(null);
    var find = function (k) {
      if (!(k in uf)) { uf[k] = k; return k; }
      while (uf[k] !== k) { uf[k] = uf[uf[k]]; k = uf[k]; }   // path halving
      return k;
    };
    var link = function (c, p) {
      if (c.parent !== null || c.key === p.key) return;
      var rc = find(c.key), rp = find(p.key);
      if (rc === rp) return;
      uf[rc] = rp; c.parent = p.key; p.children.push(c.key);
    };
    execs.forEach(function (x) {
      if (!x.chain) {
        if (x.self === null) return;
        var sn = node(x.self); sn.execs.push(x);
        if (P.model === 'parent_link' && x.t >= sn.seenAt) { sn.fields = x.lines[0].e.body; sn.seenAt = x.t; sn.observed = true; } // node paths are event-relative
        return;
      }
      var cl = x.chain.filter(isObj), rootFirst = ch.order === 'root_first';
      // depth from the depth path, else from the position (self_first: 0 = self; root_first: last = self)
      var els = cl.map(function (el, i) { return { d: ch.depth ? num(val(el, ch.depth)) : rootFirst ? cl.length - 1 - i : i, k: keyStr(val(el, N.key)), el: el }; })
        .filter(function (o) { return o.d !== null && o.k !== null; }).sort(function (a, b) { return a.d - b.d; });
      var prev = null;
      els.forEach(function (o) {
        var nd = node(o.k);
        if (x.t >= nd.seenAt) { nd.fields = o.el; nd.seenAt = x.t; } // newest observation names the node
        nd.observed = true;
        if (prev && o.d === prev.d + 1) link(nodes[prev.k], nd);
        prev = o;
      });
      var self = els.length && els[0].d === 0 ? els[0].k : x.self;
      if (self !== null) node(self).execs.push(x);
    });
    if (P.model === 'parent_link' && P.parent_link) evs.forEach(function (e) {
      var k = keyStr(val(e.body, P.parent_link.key)), pk = keyStr(val(e.body, P.parent_link.parent_key));
      if (k !== null && pk !== null) link(node(k), node(pk));
    });
    // 4. display fields: mapped node fields; a started exec newer than the last chain view renames the node
    Object.keys(nodes).forEach(function (k) {
      var nd = nodes[k], f = nd.fields, m = {};
      ['pid', 'ppid', 'name', 'image', 'user', 'uid', 'euid', 'auid'].forEach(function (n) { if (N[n]) { var v = val(f, N[n]); if (v !== undefined) m[n] = v; } });
      nd.execs.sort(function (a, b) { return a.t - b.t; });
      var last = nd.execs[nd.execs.length - 1];
      if (last && last.t >= nd.seenAt && typeof last.filename === 'string' && last.filename && (last.result === true || x2late(last))) {
        m.image_before = m.image; m.name_before = m.name;
        m.image = last.filename; m.name = basename(last.filename);
      }
      nd.view = m;
      Object.keys(nd.activity).forEach(function (kd) { nd.activity[kd].sort(actCmp); });
      nd.icon = iconFor(s, m);
    });
    function x2late(x) { return Object.keys(x.detail).some(function (d) { return x.detail[d] === true && /late/.test(d); }); }
    var focus = keyStr(resp && resp.focus);
    if (focus !== null) { var fn = node(focus); fn.focus = true; if (!fn.view) { fn.view = {}; fn.icon = iconFor(s, {}); } }
    var roots = Object.keys(nodes).filter(function (k) { return nodes[k].parent === null; });
    // root_reached of the focus's newest ancestry
    var fx = focus !== null ? nodes[focus].execs.filter(function (x) { return x.chain; }) : [], rr;
    if (fx.length) rr = fx[fx.length - 1].root_reached;
    else execs.forEach(function (x) { if (x.chain && x.root_reached !== undefined && x.chain.some(function (el) { return isObj(el) && keyStr(val(el, N.key)) === focus; })) rr = x.root_reached; });
    var tr = resp && isObj(resp.truncated) ? resp.truncated : null;
    var fe = focus !== null ? nodes[focus].execs : [];
    return {
      schema: s, focus: focus, nodes: nodes, roots: roots, execs: execs, orphans: orphans, kinds: actKinds.map(function (a) { return a.kind; }),
      flags: {
        truncated: tr && Object.keys(tr).length ? tr : null,
        host_scoped: !(resp && resp.host_scoped === false),
        root_reached: rr === undefined ? null : rr,
        incomplete: execs.some(function (x) { return !x.complete; }),
        dup_parts: dupParts,
        argv_gap: execs.some(function (x) { return x.argv_gap; }),
        incomplete_focus: fe.some(function (x) { return !x.complete; })
      }
    };
  }
  /* A schema time value -> ms since the epoch. `unit` is the line's own unit (an activity item's .unit: its
   * activity[i].time_unit, else process.exec.time_unit, else ns); without it, process.exec.time_unit (default ns). */
  var UNIT_MS = { ns: 1e-6, us: 1e-3, ms: 1, s: 1000 };
  function timeMs(s, v, unit) {
    var u = typeof unit === 'string' && has(UNIT_MS, unit) ? unit : s && s.process && s.process.exec && s.process.exec.time_unit;
    var f = has(UNIT_MS, u) ? UNIT_MS[u] : UNIT_MS.ns;
    return typeof v === 'number' && isFinite(v) ? v * f : null;
  }
  function iconFor(s, m) {
    var rules = Array.isArray(s.icons) ? s.icons : [];
    for (var i = 0; i < rules.length; i++) {
      var w = rules[i].when, v = m[w.field];
      if (typeof v !== 'string' || !v) continue;
      if (w.basename_in && w.basename_in.indexOf(basename(v)) >= 0) return rules[i].icon;
      if (w.prefix_in && w.prefix_in.some(function (p) { return v.slice(0, p.length) === p; })) return rules[i].icon;
    }
    return 'unknown';
  }

  window.SIEMSchemas = {
    load: load, parse: parseStrict, ready: function () { return reg.ready || load(); }, list: function () { return reg.list.slice(); }, errors: function () { return reg.errors.slice(); },
    byId: byId, detect: detect, forEvent: forEvent, hasProcess: hasProcess, isExec: isExec, activityKind: activityKind, treeable: treeable,
    evalCond: function (c, body) { return isObj(body) && evalCond(c, body, 0); }, condErr: function (c) { return condErr(c, 1); }, validate: validate,
    get: function (b, p) { return pathOk(p) ? get(b, p) : undefined; }, assemble: assemble, iconFor: iconFor, timeMs: timeMs, basename: basename, ICONS: ICONS.slice()
  };
})();
