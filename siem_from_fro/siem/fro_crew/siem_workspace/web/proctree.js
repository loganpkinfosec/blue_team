/* proctree.js — D70 process tree modal (M15). Fetches GET /api/proctree?event=<id> (D69), assembles with the schema
 * (schemas.js) and draws a left-to-right SVG tree: ancestry to the focus open, siblings folded into "+N more",
 * descendants expandable. Pan (drag), zoom (wheel, + / − / Fit), arrow-key navigation, Enter opens details.
 * DOM is built with createElement/createElementNS + textContent only. No risk colouring: exec state is plain text. */
(function () {
  'use strict';
  var SVGNS = 'http://www.w3.org/2000/svg';
  var W = 230, H = 78, GX = 70, GY = 16, MW = 130, MH = 34;   // node box, gaps, "+N more" box
  var OPEN_DEPTH = 2, KIDS_MAX = 50, ACT_ROWS = 500, ZMIN = 0.08, ZMAX = 3, ZOPEN = 0.6, DEPTH_MAX = 1024;   // ZOPEN: smallest zoom the tree opens fitted at
  var $ = function (id) { return document.getElementById(id); };
  var cfg = { api: null, copy: null, fmtTime: function (t) { return new Date(t).toISOString(); } };
  var st = null;   // current tree state
  var seq = 0;

  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function sv(tag, attrs, text) {
    var n = document.createElementNS(SVGNS, tag);
    if (attrs) Object.keys(attrs).forEach(function (k) { n.setAttribute(k, String(attrs[k])); });
    if (text !== undefined) n.textContent = String(text);
    return n;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function clip(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function shortExe(p) { // last two path segments
    if (typeof p !== 'string' || !p) return '';
    var s = p.split('/').filter(Boolean); return clip((p.charAt(0) === '/' && s.length > 2 ? '…/' : p.charAt(0) === '/' ? '/' : '') + s.slice(-2).join('/'), 34);
  }
  function shortKey(k) { k = String(k); return k.length > 20 ? k.slice(0, 8) + '…' + k.slice(-8) : k; }
  function show(n, on) { if (on) n.removeAttribute('hidden'); else n.setAttribute('hidden', ''); } // attribute, not .hidden: SVGElement has no hidden property in Firefox
  function fmtVal(v) { return typeof v === 'string' ? v : JSON.stringify(v); }
  /* An event time (schema unit) as "YYYY-MM-DD HH:MM:SS.mmmZ (raw)"; the raw value stays visible for exact matching. */
  function tsText(v, unit) {
    var ms = st && st.model ? window.SIEMSchemas.timeMs(st.model.schema, v, unit) : null, d = ms === null ? null : new Date(ms);
    return d && isFinite(d.getTime()) ? d.toISOString().replace('T', ' ') + ' (' + v + ')' : fmtVal(v);
  }
  function btn(cls, text, fn, label) { var b = el('button', cls, text); b.type = 'button'; if (label) b.setAttribute('aria-label', label); if (fn) b.addEventListener('click', fn); return b; }

  /* ---------- open / close ---------- */
  function open(eventId, opts) {
    var d = $('pt-dialog'), my = ++seq;
    st = { id: eventId, model: null, exp: Object.create(null), more: Object.create(null), sel: null, cur: null,
      tx: 0, ty: 0, k: 1, moved: false, lay: null, onClose: opts && opts.onClose, back: opts && opts.back || document.activeElement, kind: null };
    $('pt-title').textContent = 'Process tree';
    $('pt-sub').textContent = 'event ' + eventId;
    clear($('pt-banners')); clear($('pt-world')); clear($('pt-side')); show($('pt-side'), false);
    msg('Loading process tree…');
    if (!d.open) d.showModal();
    $('pt-close').focus();
    var sch = window.SIEMSchemas;
    Promise.all([sch.ready(), cfg.api('GET', '/api/proctree?event=' + encodeURIComponent(eventId))]).then(function (r) {
      var res = r[1];
      return res.text().then(function (t) { var j = null; try { j = JSON.parse(t); } catch (e) { j = null; } return { s: res.status, j: j }; });
    }).then(function (x) {
      if (my !== seq || !st) return;
      var j = x.j && typeof x.j === 'object' && !Array.isArray(x.j) ? x.j : {};
      if (x.s === 422) return msg(j.error === 'no_tree' ? 'No process tree for this event' + (j.schema ? ' (schema ' + j.schema + ').' : ': its log type has no process model, or it is not an exec or activity line.') : 'No process tree for this event.');
      if (x.s === 404) return msg('Event not found.');
      if (x.s === 400) return msg('Bad event id.');
      if (x.s < 200 || x.s >= 300) return msg('Could not load the process tree (' + x.s + (j.message ? ': ' + j.message : '') + ').');
      var s = sch.byId(j.schema);
      if (!s || !sch.hasProcess(s)) return msg('Schema ' + JSON.stringify(j.schema) + ' is not loaded in the browser (see the console for schema errors).');
      var t0 = performance.now();
      st.model = sch.assemble(s, j);
      st.resp = { webhook_id: j.webhook_id, os: j.os, version: j.schema_version };
      if (st.model.focus === null || !st.model.nodes[st.model.focus]) return msg('The response names no focus process.');
      msg('');
      $('pt-sub').textContent = s.label + ' · ' + Object.keys(st.model.nodes).length + ' processes · ' + (Array.isArray(j.events) ? j.events.length : 0) + ' events';
      banners();
      initExpand();
      render();
      select(st.model.focus, false);   // opens the details panel, which narrows the canvas: place the tree after it
      initialView();
      st.ms = performance.now() - t0;
      $('pt-dialog').dataset.renderMs = String(Math.round(st.ms));
    }).catch(function (e) {
      if (my !== seq || !st) return;
      msg(e && e.message === 'handled' ? 'Not signed in.' : 'Could not load the process tree: ' + (e && e.message ? e.message : 'network error'));
    });
  }
  function msg(m) { var p = $('pt-msg'); p.textContent = m || ''; show(p, !!m); show($('pt-svg'), !m); }
  function close(silent) {
    var d = $('pt-dialog');
    if (!st) { if (d.open) d.close(); return; }
    var s = st; st = null; seq++;
    if (d.open) d.close();
    clear($('pt-world')); clear($('pt-side'));
    if (s.back && document.contains(s.back) && typeof s.back.focus === 'function') s.back.focus();
    if (!silent && s.onClose) s.onClose();
  }
  function isOpen() { return !!st; }

  /* ---------- banners (data honesty) ---------- */
  function banners() {
    var b = $('pt-banners'), f = st.model.flags, add = function (t, d) { var p = el('p', 'pt-banner'); p.appendChild(el('b', null, t)); if (d) p.appendChild(document.createTextNode(' — ' + d)); b.appendChild(p); };
    if (f.truncated || f.root_reached === false) {
      var why = [];
      if (f.truncated) why.push('the server capped ' + Object.keys(f.truncated).map(function (k) { return k + ' (' + fmtVal(f.truncated[k]) + ' not shown)'; }).join(', '));
      if (f.root_reached === false) why.push('the EDR did not reach the root of the ancestry');
      add('Partial tree', why.join('; ') + '.');
    }
    if (!f.host_scoped) add('Host unknown — showing whole webhook', 'these lines carry no host field, so processes from every host on this webhook may appear.');
    if (f.incomplete) add('Incomplete exec', (f.incomplete_focus ? 'the focus process has' : 'some processes have') + ' an exec whose result line has not arrived.');
    if (st.model.orphans) add('Unlinked activity', st.model.orphans + ' activity line(s) had no process key.');
  }

  /* ---------- expansion state ---------- */
  function ancestors(k) { var out = [], n = st.model.nodes, c = n[k], g = 0; while (c && c.parent !== null && g++ < DEPTH_MAX) { out.push(c.parent); c = n[c.parent]; } return out; }
  function initExpand() {
    var m = st.model, path = ancestors(m.focus);
    st.path = Object.create(null); path.forEach(function (k) { st.path[k] = true; });
    path.forEach(function (k) { st.exp[k] = true; });
    // focus subtree open OPEN_DEPTH levels; deeper levels start folded
    var walk = function (k, d) { if (d > OPEN_DEPTH) return; st.exp[k] = true; m.nodes[k].children.forEach(function (c) { walk(c, d + 1); }); };
    walk(m.focus, 0);
  }
  function kidsOf(k) {
    var n = st.model.nodes, kids = n[k].children.slice();
    kids.sort(function (a, b) { var x = first(n[a]), y = first(n[b]); return x - y || (a < b ? -1 : 1); });
    return kids;
  }
  function first(nd) { return nd.execs.length ? nd.execs[0].t : nd.seenAt; }

  /* ---------- layout: visible tree only (collapsed subtrees are not built) ---------- */
  function visible() {
    var m = st.model, out = { items: [], byKey: Object.create(null) }, rootK = m.focus, anc = ancestors(m.focus);
    if (anc.length) rootK = anc[anc.length - 1];
    var y = 0;
    // iterative post-order so a deep chain cannot overflow the stack
    var make = function (k, depth, parentItem) { return { key: k, depth: depth, parent: parentItem, kids: [], node: m.nodes[k], y: 0 }; };
    var root = make(rootK, 0, null), stack = [{ it: root, i: -1, list: null }];
    while (stack.length) {
      var top = stack[stack.length - 1], it = top.it;
      if (top.list === null) {
        top.list = [];
        if (it.more) { /* "+N more" leaf */ }
        else if (it.depth < DEPTH_MAX && st.exp[it.key]) {
          var kids = kidsOf(it.key), onPath = st.path[it.key] && !st.more[it.key];
          if (onPath) {
            var pathKid = kids.filter(function (c) { return c === m.focus || st.path[c]; })[0], rest = kids.filter(function (c) { return c !== pathKid; });
            if (pathKid) top.list.push(make(pathKid, it.depth + 1, it));
            if (rest.length) top.list.push({ more: rest.length, owner: it.key, depth: it.depth + 1, parent: it, kids: [], key: '\u0000more:' + it.key });
          } else {
            var shown = st.more[it.key] === 'all' ? kids : kids.slice(0, KIDS_MAX);
            shown.forEach(function (c) { top.list.push(make(c, it.depth + 1, it)); });
            if (kids.length > shown.length) top.list.push({ more: kids.length - shown.length, owner: it.key, all: true, depth: it.depth + 1, parent: it, kids: [], key: '\u0000more:' + it.key });
          }
        }
        it.kids = top.list;
      }
      top.i++;
      if (top.i < top.list.length) { stack.push({ it: top.list[top.i], i: -1, list: null }); continue; }
      stack.pop();
      var h = it.more ? MH : H;
      if (!it.kids.length) { it.y = y + h / 2; y += h + GY; }
      else if (it.kids[0].key === m.focus || st.path[it.kids[0].key]) it.y = it.kids[0].y;   // ancestry runs straight, so the parent stays beside a tall focus subtree
      else it.y = (it.kids[0].y + it.kids[it.kids.length - 1].y) / 2;
      it.x = it.depth * (W + GX);
      out.items.push(it); out.byKey[it.key] = it;
    }
    out.root = root; out.h = y; return out;
  }

  /* ---------- render ---------- */
  function render() {
    var world = $('pt-world'), lay = visible(), edges = sv('g', { 'class': 'pt-edges' }), nodesG = sv('g', { 'class': 'pt-nodes' });
    clear(world); st.lay = lay;
    lay.items.forEach(function (it) {
      if (it.parent) {
        var px = it.parent.x + W, py = it.parent.y, cx = it.x, cy = it.y, mx = (px + cx) / 2;
        edges.appendChild(sv('path', { d: 'M' + px + ' ' + py + 'C' + mx + ' ' + py + ' ' + mx + ' ' + cy + ' ' + cx + ' ' + cy, 'class': 'pt-edge' }));
      }
      nodesG.appendChild(it.more ? moreBox(it) : nodeBox(it));
    });
    world.appendChild(edges); world.appendChild(nodesG);
    if (!st.cur || !lay.byKey[st.cur]) st.cur = lay.byKey[st.model.focus] ? st.model.focus : lay.root.key;
    roving();
    apply();
  }
  function nodeBox(it) {
    var nd = it.node, v = nd.view || {}, x = st.model.schema, g = sv('g', { 'class': 'pt-node' + (nd.focus ? ' focus' : '') + (st.sel === it.key ? ' sel' : ''), transform: 'translate(' + it.x + ',' + (it.y - H / 2) + ')', tabindex: -1, role: 'treeitem' });
    g.dataset.key = it.key;
    var name = typeof v.name === 'string' ? v.name : v.name === undefined ? '(unseen process)' : fmtVal(v.name);
    var who = [v.pid !== undefined ? 'pid ' + fmtVal(v.pid) : '', v.user !== undefined && v.user !== null ? fmtVal(v.user) : v.uid !== undefined ? 'uid ' + fmtVal(v.uid) : ''].filter(Boolean).join(' · ');
    var last = nd.execs[nd.execs.length - 1], state = last ? last.state : '';
    var kids = nd.children.length, aria = name + (who ? ', ' + who : '') + (state ? ', ' + state : '') + (nd.focus ? ', focus' : '') + (kids ? ', ' + kids + ' children' + (st.exp[it.key] ? '' : ' (collapsed)') : '');
    g.setAttribute('aria-label', aria);
    if (kids) g.setAttribute('aria-expanded', String(!!st.exp[it.key]));
    g.appendChild(sv('rect', { width: W, height: H, rx: 6, 'class': 'pt-box' }));
    var use = sv('use', { href: '#ic-' + nd.icon, x: 10, y: 10, width: 26, height: 26, 'class': 'pt-ic ic-' + nd.icon });
    g.appendChild(use);
    g.appendChild(sv('text', { x: 44, y: 22, 'class': 'pt-name' }, clip(name, 22)));
    g.appendChild(sv('text', { x: 44, y: 38, 'class': 'pt-who' }, clip(who, 28)));
    g.appendChild(sv('text', { x: 10, y: 56, 'class': 'pt-exe' }, shortExe(typeof v.image === 'string' ? v.image : '')));
    if (state) g.appendChild(sv('text', { x: 10, y: 71, 'class': 'pt-state' }, clip(state, 36)));
    var tl = sv('title', null, name + (typeof v.image === 'string' ? '\n' + v.image : '') + (state ? '\n' + state : '')); g.appendChild(tl);
    if (kids) {
      var t = sv('g', { 'class': 'pt-tog', transform: 'translate(' + (W - 4) + ',' + (H / 2 - 10) + ')' });
      t.appendChild(sv('rect', { width: 30, height: 20, rx: 10 }));
      t.appendChild(sv('text', { x: 15, y: 14 }, (st.exp[it.key] ? '−' : '+') + (kids > 99 ? '99+' : kids)));
      t.dataset.tog = it.key; g.appendChild(t);
    }
    return g;
  }
  function moreBox(it) {
    var g = sv('g', { 'class': 'pt-more', transform: 'translate(' + it.x + ',' + (it.y - MH / 2) + ')', tabindex: -1, role: 'treeitem' });
    g.dataset.key = it.key; g.dataset.more = it.owner; if (it.all) g.dataset.all = '1';
    var label = '+' + it.more + ' more';
    g.setAttribute('aria-label', label + (it.all ? ' children' : ' siblings') + ', press Enter to show');
    g.appendChild(sv('rect', { width: MW, height: MH, rx: 17, 'class': 'pt-box' }));
    g.appendChild(sv('text', { x: MW / 2, y: MH / 2 + 5 }, label));
    return g;
  }
  function roving() {
    Array.prototype.forEach.call($('pt-world').querySelectorAll('[role=treeitem]'), function (g) { g.setAttribute('tabindex', g.dataset.key === st.cur ? '0' : '-1'); });
  }
  function gOf(k) { var all = $('pt-world').querySelectorAll('[role=treeitem]'); for (var i = 0; i < all.length; i++) if (all[i].dataset.key === k) return all[i]; return null; }

  /* ---------- pan / zoom: one transform on the world group ---------- */
  function apply() { $('pt-world').setAttribute('transform', 'translate(' + st.tx + ',' + st.ty + ') scale(' + st.k + ')'); $('pt-zoom').textContent = Math.round(st.k * 100) + '%'; }
  function view() { var r = $('pt-svg').getBoundingClientRect(); return { w: r.width || 800, h: r.height || 600, l: r.left, t: r.top }; }
  function zoomAt(f, cx, cy) {
    var k = Math.max(ZMIN, Math.min(ZMAX, st.k * f)); f = k / st.k;
    st.moved = true; st.tx = cx - (cx - st.tx) * f; st.ty = cy - (cy - st.ty) * f; st.k = k; apply();
  }
  function bounds() {
    var b = { x0: Infinity, y0: Infinity, x1: -Infinity, y1: -Infinity };
    st.lay.items.forEach(function (it) { var w = it.more ? MW : W + 30, h = it.more ? MH : H; b.x0 = Math.min(b.x0, it.x); b.x1 = Math.max(b.x1, it.x + w); b.y0 = Math.min(b.y0, it.y - h / 2); b.y1 = Math.max(b.y1, it.y + h / 2); });
    return b;
  }
  function fitZoom(v, b) { return Math.max(ZMIN, Math.min(1.25, (v.w - 40) / (b.x1 - b.x0), (v.h - 40) / (b.y1 - b.y0))); }
  function fit() {
    if (!st.lay.items.length) return;
    var v = view(), b = bounds(), k = fitZoom(v, b);
    st.k = k; st.tx = (v.w - (b.x1 - b.x0) * k) / 2 - b.x0 * k; st.ty = (v.h - (b.y1 - b.y0) * k) / 2 - b.y0 * k; apply();
  }
  function initialView() { // fitted when that stays readable, else 100% on the focus with its parent beside it
    var f = st.lay.byKey[st.model.focus], v = view(), m = 24;
    if (!f || fitZoom(v, bounds()) >= ZOPEN) { fit(); return; }
    st.k = 1; st.tx = v.w / 2 - (f.x + W / 2); st.ty = v.h / 2 - f.y;
    if (f.parent && f.parent.x + st.tx < m) st.tx = m - f.parent.x;
    if (f.x + W + st.tx > v.w - m) st.tx = v.w - m - W - f.x;   // narrow canvas: the focus wins over the parent
    apply();
  }
  function reveal(it) { // pan just enough to keep a node in view
    var v = view(), w = (it.more ? MW : W) * st.k, h = (it.more ? MH : H) * st.k, x = it.x * st.k + st.tx, y = (it.y * st.k + st.ty) - h / 2, m = 24, tx = st.tx, ty = st.ty;
    if (x < m) st.tx += m - x; else if (x + w > v.w - m) st.tx -= x + w - (v.w - m);
    if (y < m) st.ty += m - y; else if (y + h > v.h - m) st.ty -= y + h - (v.h - m);
    if (st.tx !== tx || st.ty !== ty) st.moved = true;
    apply();
  }

  /* ---------- interaction ---------- */
  function toggle(k) { st.exp[k] = !st.exp[k]; st.cur = k; render(); focusCur(); }
  function expandMore(owner, all) { if (all) st.more[owner] = 'all'; else st.more[owner] = true; st.cur = owner; render(); var it = st.lay.byKey[owner]; if (it && it.kids.length > 1) st.cur = it.kids[1].key; focusCur(); }
  function focusCur() { roving(); var g = gOf(st.cur), it = st.lay.byKey[st.cur]; if (it) reveal(it); if (g) g.focus({ preventScroll: true }); }
  function activate(g) {
    if (g.dataset.more) expandMore(g.dataset.more, !!g.dataset.all);
    else select(g.dataset.key, true);
  }
  function onKey(e) {
    if (!st || !st.lay) return;
    var it = st.lay.byKey[st.cur]; if (!it) return;
    var sib = it.parent ? it.parent.kids : [it], i = sib.indexOf(it), to = null;
    if (e.key === 'ArrowLeft') { if (it.parent) to = it.parent; }
    else if (e.key === 'ArrowRight') {
      if (!it.more && it.node.children.length && !st.exp[it.key]) { toggle(it.key); var n2 = st.lay.byKey[it.key]; if (n2 && n2.kids[0]) { st.cur = n2.kids[0].key; focusCur(); } e.preventDefault(); return; }
      if (it.kids.length) to = it.kids[0];
    }
    else if (e.key === 'ArrowUp') { if (i > 0) to = sib[i - 1]; }
    else if (e.key === 'ArrowDown') { if (i < sib.length - 1) to = sib[i + 1]; }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); var g = gOf(st.cur); if (g) activate(g); return; }
    else if (e.key === '+' || e.key === '=') { var v = view(); zoomAt(1.2, v.w / 2, v.h / 2); e.preventDefault(); return; }
    else if (e.key === '-') { var v2 = view(); zoomAt(1 / 1.2, v2.w / 2, v2.h / 2); e.preventDefault(); return; }
    else return;
    e.preventDefault();
    if (to) { st.cur = to.key; focusCur(); }
  }
  function bindCanvas() {
    var svg = $('pt-svg'), drag = null;
    svg.addEventListener('pointerdown', function (e) {
      if (!st || e.button !== 0) return;
      drag = { x: e.clientX, y: e.clientY, tx: st.tx, ty: st.ty, moved: false, id: e.pointerId };
    });
    svg.addEventListener('pointermove', function (e) {
      if (!drag || !st) return;
      var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 5) return;
      if (!drag.moved) { drag.moved = true; try { svg.setPointerCapture(drag.id); } catch (x) { /* ignore */ } svg.classList.add('panning'); }
      st.moved = true; st.tx = drag.tx + dx; st.ty = drag.ty + dy; apply();
    });
    var end = function () { if (drag && drag.moved) { svg.classList.remove('panning'); st && (st.dragged = true); } drag = null; };
    svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', end);
    svg.addEventListener('click', function (e) {
      if (!st) return;
      if (st.dragged) { st.dragged = false; return; }
      var t = e.target.closest ? e.target.closest('[data-tog],[role=treeitem]') : null;
      if (!t) return;
      if (t.dataset.tog) { toggle(t.dataset.tog); return; }
      st.cur = t.dataset.key; roving(); t.focus({ preventScroll: true }); activate(t);
    });
    svg.addEventListener('wheel', function (e) {
      if (!st || !st.lay) return;
      e.preventDefault(); var v = view(); zoomAt(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX - v.l, e.clientY - v.t);
    }, { passive: false });
    svg.addEventListener('keydown', onKey);
    svg.addEventListener('focusin', function (e) { var t = e.target; if (st && t.dataset && t.dataset.key) { st.cur = t.dataset.key; } });
  }

  /* ---------- details side panel ---------- */
  function select(k, focusPanel) {
    var nd = st.model.nodes[k]; if (!nd) return;
    st.sel = k;
    Array.prototype.forEach.call($('pt-world').querySelectorAll('.pt-node'), function (g) { g.classList.toggle('sel', g.dataset.key === k); });
    var side = $('pt-side'), v = nd.view || {}; clear(side); show(side, true);
    var head = el('div', 'pt-side-head');
    var h = el('h3', null, typeof v.name === 'string' ? v.name : '(unseen process)'); h.id = 'pt-side-title'; h.tabIndex = -1;
    head.appendChild(h);
    head.appendChild(btn('btn small ghost', '×', function () { show(side, false); st.sel = null; focusCur(); }, 'Close details'));
    side.appendChild(head);
    if (nd.focus) side.appendChild(el('p', 'muted', 'Focus process (the event you opened).'));
    var dl = el('dl', 'pt-kv');
    var row = function (label, value, copyVal) {
      if (value === undefined) return;
      dl.appendChild(el('dt', null, label));
      var dd = el('dd'), txt = fmtVal(value), code = el('code', 'ioc-val', txt);
      dd.appendChild(code);
      if (copyVal !== false && txt !== '' && cfg.copy) { var b = btn('ioc-copy', 'Copy', null, 'Copy ' + label); b.addEventListener('click', function () { cfg.copy(b, code, copyVal === undefined ? txt : copyVal); }); dd.appendChild(b); }
      dl.appendChild(dd);
    };
    row('key', shortKey(k), k);
    var f = nd.fields || {}, N = st.model.schema.process.node;
    // fields taken from the chain of the process's own exec describe the caller, before the new image
    var own = nd.execs.filter(function (x) { return !!x.chain && x.chain.indexOf(nd.fields) >= 0; })[0], atCall = !!own;
    var ax = nd.focus ? own || nd.execs[nd.execs.length - 1] : null, after = ax ? ax.result_image : undefined;
    var afterRow = function () { row((N.image || 'image') + ' (after exec)', after); after = undefined; };  // next to the image row, once
    Object.keys(f).forEach(function (n) {
      if (n !== N.key) row(n + (atCall && (n === N.name || n === N.image) ? ' (at exec call)' : ''), f[n]);
      if (n === N.image) afterRow();
    });
    afterRow();
    side.appendChild(sec('Process', dl));
    nd.execs.forEach(function (x, i) { side.appendChild(execSec(x, i, nd.execs.length)); });
    side.appendChild(activitySec(nd));
    if (focusPanel) h.focus();
  }
  function sec(title, body) { var s = el('section', 'pt-sec'); s.appendChild(el('h4', null, title)); s.appendChild(body); return s; }
  function execSec(x, i, n) {
    var dl = el('dl', 'pt-kv'), add = function (label, value, copy) {
      if (value === undefined || value === null && label !== 'syscall') return;
      dl.appendChild(el('dt', null, label));
      var dd = el('dd'), txt = fmtVal(value), code = el('code', 'ioc-val', txt); dd.appendChild(code);
      if (copy !== false && cfg.copy) { var b = btn('ioc-copy', 'Copy', null, 'Copy ' + label); b.addEventListener('click', function () { cfg.copy(b, code, txt); }); dd.appendChild(b); }
      dl.appendChild(dd);
    };
    add('state', x.state, false);
    add('filename', x.filename);
    add('syscall', x.syscall, false);
    if (x.argv) add('argv', x.argv.map(function (a) { return a === null ? '(missing part)' : a; }).join(' '));
    if (x.argv_differs) add('exec_argv (kernel copy, differs)', x.exec_argv.map(function (a) { return a === null ? '(missing part)' : a; }).join(' '));
    else if (x.exec_argv && !x.argv) add('exec_argv', x.exec_argv.join(' '));
    if (x.argv_gap) add('argv_gap', 'argv parts missing or over the budget: shown up to the gap', false);
    Object.keys(x.detail).forEach(function (k) { add(k, x.detail[k], false); });
    add('ts', x.time === null ? undefined : tsText(x.time), false);
    add('received', cfg.fmtTime(x.t), false);
    if (!x.complete) add('note', 'the result line for this exec has not arrived', false);
    var links = el('p', 'pt-links'); links.appendChild(document.createTextNode('Lines: '));
    x.ids.forEach(function (id, j) { var a = el('a', null, j === 0 ? 'part ' + j : String(j)); a.href = '#event/' + id; links.appendChild(a); links.appendChild(document.createTextNode(' ')); });
    var box = el('div'); box.appendChild(dl); box.appendChild(links);
    return sec('Exec' + (n > 1 ? ' ' + (i + 1) + ' of ' + n : ''), box);
  }
  function activitySec(nd) {
    var kinds = st.model.kinds, box = el('div'), tabs = el('div', 'pt-tabs'), panel = el('div', 'pt-act');
    tabs.setAttribute('role', 'tablist');
    if (!kinds.length) { box.appendChild(el('p', 'muted', 'This schema defines no activity kinds.')); return sec('Activity', box); }
    var cur = st.kind && kinds.indexOf(st.kind) >= 0 ? st.kind : null;
    if (!cur) { cur = kinds[0]; for (var i = 0; i < kinds.length; i++) if ((nd.activity[kinds[i]] || []).length) { cur = kinds[i]; break; } }
    var bs = [];
    var showKind = function (kd, focus) {
      st.kind = kd;
      bs.forEach(function (b) { var on = b.dataset.kind === kd; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; b.classList.toggle('active', on); if (on && focus) b.focus(); });
      clear(panel);
      var rows = nd.activity[kd] || [];
      if (!rows.length) { panel.appendChild(el('p', 'muted', 'No ' + kd + ' activity for this process in view.')); return; }
      var ol = el('ol', 'pt-rows');
      rows.slice(0, ACT_ROWS).forEach(function (r) {
        var li = el('li'), a = el('a', 'mono', r.time !== null ? tsText(r.time, r.unit) : cfg.fmtTime(r.t)); a.href = '#event/' + r.id;
        a.title = 'Open this log line'; li.appendChild(a);
        r.summary.forEach(function (s) { li.appendChild(el('span', 'pt-sum', ' ' + s[0] + '=' + clip(fmtVal(s[1]), 120))); });
        ol.appendChild(li);
      });
      panel.appendChild(ol);
      if (rows.length > ACT_ROWS) panel.appendChild(el('p', 'muted', (rows.length - ACT_ROWS) + ' more not listed.'));
    };
    kinds.forEach(function (kd) {
      var n = (nd.activity[kd] || []).length, b = btn('pt-tab', kd + ' (' + n + ')', function () { showKind(kd, false); });
      b.dataset.kind = kd; b.setAttribute('role', 'tab'); bs.push(b); tabs.appendChild(b);
    });
    tabs.addEventListener('keydown', function (e) {
      var i = kinds.indexOf(st.kind), d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (d) { e.preventDefault(); showKind(kinds[(i + d + kinds.length) % kinds.length], true); }
    });
    box.appendChild(tabs); box.appendChild(panel); showKind(cur, false);
    return sec('Activity', box);
  }

  /* ---------- focus trap (showModal makes the page inert; Tab also wraps inside) ---------- */
  function trap(e) {
    if (e.key !== 'Tab' || !st) return;
    var f = Array.prototype.filter.call($('pt-dialog').querySelectorAll('button, a[href], [tabindex="0"]'), function (n) { return !n.closest('[hidden]') && n.getClientRects().length; });
    if (!f.length) return;
    var a = f[0], z = f[f.length - 1];
    if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); }
    else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
  }

  function init(o) {
    cfg.api = o.api; cfg.copy = o.copy || null; if (o.fmtTime) cfg.fmtTime = o.fmtTime;
    var d = $('pt-dialog');
    d.addEventListener('cancel', function (e) { e.preventDefault(); close(false); }); // Esc
    d.addEventListener('keydown', trap);
    $('pt-close').addEventListener('click', function () { close(false); });
    $('pt-zin').addEventListener('click', function () { if (st && st.lay) { var v = view(); zoomAt(1.25, v.w / 2, v.h / 2); } });
    $('pt-zout').addEventListener('click', function () { if (st && st.lay) { var v = view(); zoomAt(1 / 1.25, v.w / 2, v.h / 2); } });
    $('pt-fit').addEventListener('click', function () { if (st && st.lay) { st.moved = true; fit(); } });
    bindCanvas();
    new ResizeObserver(function () { if (st && st.lay && !st.moved) initialView(); }).observe(d);
  }
  window.SIEMProcTree = { init: init, open: open, close: close, isOpen: isOpen, current: function () { return st ? st.id : null; },
    _state: function () { return st; } };
})();
