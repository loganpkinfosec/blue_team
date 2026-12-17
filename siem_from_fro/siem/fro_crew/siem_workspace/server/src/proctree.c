/* proctree.c — GET /api/proctree (PLAN.md M15 D69 + Q-M15-2). OWNER: crew-2. See proctree.h.
 * Steps, all on one dbpool connection, every filter scoped {webhook_id, category:"endpoint", [body.<host>]}:
 *   (a) parts of the focus exec (same group value within ±window of the focus, nearest per part index);
 *   (b) descendants: exec lines whose chain contains the focus key;
 *   (c) siblings: exec lines whose chain holds the parent key at depth 0 or 1 ($elemMatch, depth $in [0,1]: the
 *       parent's own exec and its direct children, Fro-accepted deviation), newest first, capped;
 *   (d) parts of every exec found by (b) and (c), batched by $in;
 *   (e) activity lines whose key is a node in view, capped per (node, kind) and overall.
 * No mongo_* call is made inside a find callback: callbacks only copy and classify.
 *
 * Memory and cost bounds (M15-F, crew-1 review):
 *   - Held event copies count against the store cap (16 MiB): kept lines AND part candidates. Parts are a two-step
 *     lookup: candidates are projected to _id/received_at/group/index/self key/host only, winners are chosen, and
 *     only the winners are fetched whole, by _id in $in chunks. Hitting the byte cap flags truncated.parts.
 *   - Activity: one $group aggregate per key path and $in chunk of node keys, grouped by (node key, event-type value)
 *     with $topN act_max+1 ids each (oldest first; the +1 detects a cap hit), so a noisy node or kind fills only its own quota. Candidates are
 *     fetched whole by _id, round-robin over nodes, up to a scan budget (events_max * PT_SCAN_MULT per key path),
 *     and kept up to act_max per (node, kind). A cap hit or a timed-out aggregate flags truncated.activity and the
 *     next chunk / key path still runs. (There is no schema API turning an activity cond into a Mongo filter, so
 *     the server-side split is by the schema's event-type path, Fro-accepted deviation; the kind cond is evaluated
 *     here on each line.)
 *   - Host scope: the focus host must be a string (else 422 reason "bad_host"); every scoped filter requires
 *     {$eq: host, $type: "string", $not: {$type: "array"}}, and every kept line is re-checked here, so an array host
 *     never joins two trees. A missing (or null) host gives webhook scope with "host_scoped":false.
 *   - Response cap 4 MiB: the focus line is always emitted; any other line is emitted only if it fits (checked before
 *     appending, rolled back if the rendered JSON overshoots), else skipped and its category flagged.
 *   - A focus line too large to hold → 422 {"error":"no_tree",...,"reason":"too_large"}.
 *
 * Accepted (Fro, M15-F), not fixed:
 *   - truncated.<cat> values are cap-hit counts, not item counts.
 *   - LOW-5: indexes are created only at start (api_ensure_indexes); the compound parts index assumes body.seq.
 *     A schema.h API for the part-group index will come if a non-seq schema appears.
 *   - LOW-7: kp middle argv parts carry no uuid, so a part without a self key is accepted inside the ±window;
 *     a part that carries a self key must match the anchor's (a seq reused after a module reload is refused). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "proctree.h"
#include "dbpool.h"
#include "json.h"
#include "net.h"
#include "schema.h"
#include <stdio.h>
#include <stdlib.h>

#define PT_STORE_MAX ((size_t)16 << 20)   /* bytes of event docs held per request (copies) */
#define PT_SCAN_MULT 4                    /* activity: fetch at most events_max * this candidates per key path */
#define PT_QUERY_MS  5000                 /* maxTimeMS per query */
#define PT_DEPTH_MAX 4096
#define PT_ETYPE_MAX 16                   /* activity: distinct event-type values per node per aggregate */
#define PT_ACT_CAND_MAX 200000            /* activity: candidate ids held per aggregate (24 B each) */

static struct { int events_max, sib_max, act_max, window_s; } g_lim = { 2000, 50, 200, 600 };
static size_t g_store_max = PT_STORE_MAX, g_out_max = PT_OUT_MAX;
static char g_coll[64] = "events";

void proctree_set_test_caps(size_t store_max, size_t out_max) {
    g_store_max = store_max ? store_max : PT_STORE_MAX;
    g_out_max = out_max >= 512 ? out_max : PT_OUT_MAX;
}

int proctree_set_limits(int events_max, int sib_max, int act_max, int window_s) {
    if (events_max < 1 || events_max > 20000 || sib_max < 0 || sib_max > 1000 || act_max < 0 || act_max > 10000 ||
        window_s < 1 || window_s > 86400) return -EINVAL;
    g_lim.events_max = events_max; g_lim.sib_max = sib_max; g_lim.act_max = act_max; g_lim.window_s = window_s;
    return 0;
}

void proctree_set_collection(const char *coll) {
    if (coll && *coll && strlen(coll) < sizeof g_coll) snprintf(g_coll, sizeof g_coll, "%s", coll);
}

/* ------------------------------------------------------------------ values, paths, builders */

int pt_val_from_iter(const bson_iter *it, pt_val *out) {
    switch (it->type) {
    case BSON_T_UTF8: case BSON_T_INT32: case BSON_T_INT64: case BSON_T_DOUBLE: case BSON_T_BOOL: case BSON_T_NULL:
        out->type = it->type; out->val = it->val; out->len = it->val_len;
        return 0;
    default: return -EINVAL;
    }
}

int pt_val_eq(const pt_val *a, const pt_val *b) {
    return a->type == b->type && a->len == b->len && (a->len == 0 || !memcmp(a->val, b->val, a->len));
}

/* Appends a scalar under key, re-reading it through the typed getters (the builder checks it again). */
static void append_val(bson_t *d, const char *key, const pt_val *v) {
    bson_iter it = { 0 };
    it.type = v->type; it.val = v->val; it.val_len = v->len;
    int32_t i32; int64_t i64; double dv; int b; str_t s;
    switch (v->type) {
    case BSON_T_UTF8:   if (bson_iter_utf8(&it, &s) == 0) { bson_append_utf8(d, key, s.p, s.n); return; } break;
    case BSON_T_INT32:  if (bson_iter_int32(&it, &i32) == 0) { bson_append_int32(d, key, i32); return; } break;
    case BSON_T_INT64:  if (bson_iter_int64(&it, &i64) == 0) { bson_append_int64(d, key, i64); return; } break;
    case BSON_T_DOUBLE: if (bson_iter_double(&it, &dv) == 0) { bson_append_double(d, key, dv); return; } break;
    case BSON_T_BOOL:   if (bson_iter_bool(&it, &b) == 0) { bson_append_bool(d, key, b); return; } break;
    case BSON_T_NULL:   bson_append_null(d, key); return;
    default: break;
    }
    d->err = -EINVAL;
}

static int seg_ok(const char *s, size_t n) {
    return n > 0 && s[0] != '$';
}

static int path_ok(const char *p) {
    size_t n = strlen(p), st = 0;
    if (!n || n >= PT_PATH_MAX) return 0;
    for (size_t i = 0; i <= n; i++)
        if (i == n || p[i] == '.') {
            if (!seg_ok(p + st, i - st)) return 0;
            st = i + 1;
        }
    return 1;
}

int pt_body_path(char *out, const char *p1, const char *p2) {
    if (!p1 || !path_ok(p1) || (p2 && !path_ok(p2))) return -EINVAL;
    int w = p2 ? snprintf(out, PT_PATH_MAX, "body.%s.%s", p1, p2) : snprintf(out, PT_PATH_MAX, "body.%s", p1);
    return w > 0 && (size_t)w < PT_PATH_MAX ? 0 : -EINVAL;
}

static void scope_append(bson_t *f, const pt_scope *sc) {
    bson_append_oid(f, "webhook_id", sc->webhook);
    bson_append_cstr(f, "category", "endpoint");
    if (sc->has_host) {   /* a string host only: equality alone would also match an array holding it */
        bson_append_doc_begin(f, sc->host_path);
        append_val(f, "$eq", &sc->host);
        bson_append_cstr(f, "$type", "string");
        bson_append_doc_begin(f, "$not");
        bson_append_cstr(f, "$type", "array");
        bson_append_doc_end(f);
        bson_append_doc_end(f);
    }
}

static inline void idx_key(char k[12], size_t i) { snprintf(k, 12, "%zu", i); }

int pt_build_parts(bson_t *f, const pt_scope *sc, const char *group_path, const pt_val *groups, size_t n,
                   int64_t from_ms, int64_t to_ms) {
    char k[12];
    if (!n || n > PT_IN_CHUNK) return -EINVAL;
    scope_append(f, sc);
    bson_append_doc_begin(f, group_path);
    bson_append_array_begin(f, "$in");
    for (size_t i = 0; i < n; i++) { idx_key(k, i); append_val(f, k, &groups[i]); }
    bson_append_array_end(f);
    bson_append_doc_end(f);
    bson_append_doc_begin(f, "received_at");
    bson_append_datetime(f, "$gte", from_ms);
    bson_append_datetime(f, "$lte", to_ms);
    bson_append_doc_end(f);
    return bson_finish(f);
}

int pt_build_keys(bson_t *f, const pt_scope *sc, const char *path, const char *const *keys, size_t n) {
    char k[12];
    if (!n || n > PT_IN_CHUNK) return -EINVAL;
    scope_append(f, sc);
    bson_append_doc_begin(f, path);
    bson_append_array_begin(f, "$in");
    for (size_t i = 0; i < n; i++) { idx_key(k, i); bson_append_cstr(f, k, keys[i]); }
    bson_append_array_end(f);
    bson_append_doc_end(f);
    return bson_finish(f);
}

int pt_build_siblings(bson_t *f, const pt_scope *sc, const char *chain_path, const char *node, const char *depth,
                      const char *parent) {
    if (!chain_path || !node || !depth || !parent || !path_ok(node) || !path_ok(depth)) return -EINVAL;
    scope_append(f, sc);
    bson_append_doc_begin(f, chain_path);
    bson_append_doc_begin(f, "$elemMatch");
    bson_append_cstr(f, node, parent);
    bson_append_doc_begin(f, depth);   /* 0: the parent's own exec, 1: its direct children */
    bson_append_array_begin(f, "$in");
    bson_append_int32(f, "0", 0);
    bson_append_int32(f, "1", 1);
    bson_append_array_end(f);
    bson_append_doc_end(f);
    bson_append_doc_end(f);
    bson_append_doc_end(f);
    return bson_finish(f);
}

/* {webhook_id, category, [host], _id: {$in: ids}}: the whole-line fetch of chosen candidates. */
static int build_ids(bson_t *f, const pt_scope *sc, const uint8_t (*ids)[12], size_t n) {
    char k[12];
    if (!n || n > PT_IN_CHUNK) return -EINVAL;
    scope_append(f, sc);
    bson_append_doc_begin(f, "_id");
    bson_append_array_begin(f, "$in");
    for (size_t i = 0; i < n; i++) { idx_key(k, i); bson_append_oid(f, k, ids[i]); }
    bson_append_array_end(f);
    bson_append_doc_end(f);
    return bson_finish(f);
}

int pt_build_projection(bson_t *p) {
    static const char *const F[] = { "_id", "received_at", "webhook_id", "category", "body" };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(F); i++) bson_append_int32(p, F[i], 1);
    return bson_finish(p);
}

/* ------------------------------------------------------------------ indexes */

static int make_index(mongo_conn *c, const char *coll, const char *const *keys, const int *dirs, int nk, const char *name) {
    bson_t k, pf;
    bson_init(&k);
    bson_init(&pf);
    for (int i = 0; i < nk; i++) bson_append_int32(&k, keys[i], dirs[i]);
    bson_append_cstr(&pf, "category", "endpoint");
    int rc = bson_finish(&k);
    if (rc == 0) rc = bson_finish(&pf);
    if (rc == 0) rc = mongo_create_index_partial(c, coll, &k, name, 0, &pf);
    if (rc != 0) siem_log("index %s.%s: %s (%s)", coll, name, strerror(-rc), mongo_last_error(c));
    bson_free(&k);
    bson_free(&pf);
    return rc;
}

int proctree_ensure_indexes(mongo_conn *c, const char *coll) {
    static const char *const ck[] = { "webhook_id", "body.seq", "received_at" };   /* parts lookup (D69 a/d) */
    static const int cd[] = { 1, 1, 1 };
    int first = make_index(c, coll, ck, cd, 3, "webhook_body_seq_received_ep");
    if (first != 0 && !mongo_is_open(c)) return first;
    char **paths = NULL;
    size_t n = schema_index_paths(&paths);
    for (size_t i = 0; i < n; i++) {
        char path[PT_PATH_MAX], name[PT_PATH_MAX + 8];
        if (pt_body_path(path, paths[i], NULL) != 0) { siem_log("index path skipped (invalid)"); continue; }
        int w = snprintf(name, sizeof name, "%s_ep", path);
        if (w <= 0 || (size_t)w >= sizeof name) continue;
        for (char *q = name; *q; q++) if (*q == '.') *q = '_';
        const char *kk[1] = { path };
        int dd[1] = { 1 };
        int rc = make_index(c, coll, kk, dd, 1, name);
        if (rc != 0 && !first) first = rc;
        if (rc != 0 && !mongo_is_open(c)) break;   /* timed out mid-build: the build continues; retried on reconnect */
    }
    schema_index_paths_free(paths, n);
    return first;
}

/* ------------------------------------------------------------------ request state */

enum { CAT_FOCUS = 0, CAT_PARTS, CAT_DESC, CAT_SIB, CAT_ACT, CAT_N };
static const char *const TRUNC_NAME[CAT_N] = { NULL, "parts", "descendants", "siblings", "activity" };

typedef struct {
    uint8_t *doc; size_t len;            /* owned copy of the projected event */
    const uint8_t *body; size_t blen;    /* inside doc */
    uint8_t id[12];
    int64_t t;
    int cat, exec;
    long anchor;                         /* parts: index of the line it was assembled with; -1 none */
} pt_line;

typedef struct { char *k; uint32_t n, h; int cnt; } ks_ent;
typedef struct { ks_ent *t; size_t cap, n, max; size_t *order; } keyset;

typedef struct {
    mongo_conn *c;
    const schema_t *s;
    pt_scope sc;
    char chain[PT_PATH_MAX], chain_key[PT_PATH_MAX], group[PT_PATH_MAX];   /* body.tree, body.tree.uuid, body.seq */
    const char *p_chain, *p_depth, *p_node, *p_self, *p_group, *p_index, *p_host, *p_etype;   /* body-relative schema paths */
    pt_line *ln; size_t n, cap, bytes;
    uint8_t (*ids)[12]; uint8_t *used; size_t idcap;
    keyset keys;
    int trunc[CAT_N];
    int err;
    char focus[PT_KEY_MAX + 1], parent[PT_KEY_MAX + 1];
} pt_ctx;

static inline uint32_t fnv(const void *p, size_t n) {
    const uint8_t *b = p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 16777619u;
    return h;
}

static size_t pow2_at_least(size_t v) { size_t c = 16; while (c < v) c <<= 1; return c; }

/* _id set (kept lines only). 1 inserted, 0 already there. */
static int id_add(pt_ctx *x, const uint8_t id[12]) {
    size_t m = x->idcap - 1, i = fnv(id, 12) & m;
    while (x->used[i]) {
        if (!memcmp(x->ids[i], id, 12)) return 0;
        i = (i + 1) & m;
    }
    x->used[i] = 1;
    memcpy(x->ids[i], id, 12);
    return 1;
}

static int id_has(const pt_ctx *x, const uint8_t id[12]) {
    size_t m = x->idcap - 1, i = fnv(id, 12) & m;
    while (x->used[i]) {
        if (!memcmp(x->ids[i], id, 12)) return 1;
        i = (i + 1) & m;
    }
    return 0;
}

static int ks_init(keyset *s, size_t max) {
    s->max = max;
    s->cap = pow2_at_least(max * 2);
    s->n = 0;
    s->t = calloc(s->cap, sizeof *s->t);
    s->order = calloc(max, sizeof *s->order);
    return s->t && s->order ? 0 : -ENOMEM;
}

static void ks_free(keyset *s) {
    if (s->t) for (size_t i = 0; i < s->cap; i++) free(s->t[i].k);
    free(s->t);
    free(s->order);
    memset(s, 0, sizeof *s);
}

/* Slot of key, or -1. */
static long ks_find(const keyset *s, const char *k, size_t n) {
    uint32_t h = fnv(k, n);
    size_t m = s->cap - 1, i = h & m;
    while (s->t[i].k) {
        if (s->t[i].h == h && s->t[i].n == n && !memcmp(s->t[i].k, k, n)) return (long)i;
        i = (i + 1) & m;
    }
    return -1;
}

/* 1 added, 0 already there, -ENOSPC full, -ENOMEM. */
static int ks_add(keyset *s, const char *k, size_t n) {
    if (ks_find(s, k, n) >= 0) return 0;
    if (s->n >= s->max) return -ENOSPC;
    uint32_t h = fnv(k, n);
    size_t m = s->cap - 1, i = h & m;
    while (s->t[i].k) i = (i + 1) & m;
    char *c = malloc(n + 1);
    if (!c) return -ENOMEM;
    memcpy(c, k, n);
    c[n] = 0;
    s->t[i].k = c; s->t[i].n = (uint32_t)n; s->t[i].h = h; s->t[i].cnt = 0;
    s->order[s->n++] = i;
    return 1;
}

/* A process key: a UTF-8 string of 1..PT_KEY_MAX bytes without NUL. */
static int key_at(const uint8_t *doc, size_t len, const char *path, str_t *out) {
    bson_iter it;
    if (!path || bson_find(doc, len, path, &it) != 1 || bson_iter_utf8(&it, out) != 0) return 0;
    return out->n > 0 && out->n <= PT_KEY_MAX && !memchr(out->p, 0, out->n);
}

static int body_of(const uint8_t *doc, size_t len, const uint8_t **b, size_t *bl) {
    bson_iter it;
    return bson_find(doc, len, "body", &it) == 1 && it.type == BSON_T_DOC && bson_iter_doc(&it, b, bl) == 0;
}

/* Host scope re-checked on a fetched body: with a host scope, the line's host must be the same string. */
static int host_ok(const pt_ctx *x, const uint8_t *body, size_t blen) {
    if (!x->sc.has_host) return 1;
    bson_iter it;
    pt_val v;
    return bson_find(body, blen, x->p_host, &it) == 1 && it.type == BSON_T_UTF8 && pt_val_from_iter(&it, &v) == 0 &&
           pt_val_eq(&v, &x->sc.host);
}

/* Copies one projected event doc into a line (not yet kept). 0, -EBADMSG (skip), -ENOMEM. */
static int line_make(const uint8_t *doc, size_t len, pt_line *l) {
    bson_iter it;
    const uint8_t *o;
    memset(l, 0, sizeof *l);
    l->anchor = -1;
    if (bson_find(doc, len, "_id", &it) != 1 || bson_iter_oid(&it, &o) != 0) return -EBADMSG;
    memcpy(l->id, o, 12);
    if (bson_find(doc, len, "received_at", &it) != 1 || bson_iter_datetime(&it, &l->t) != 0) return -EBADMSG;
    if (!(l->doc = malloc(len))) return -ENOMEM;
    memcpy(l->doc, doc, len);
    l->len = len;
    if (!body_of(l->doc, len, &l->body, &l->blen)) { free(l->doc); l->doc = NULL; return -EBADMSG; }
    return 0;
}

/* Keeps a line (takes ownership). 1 kept, 0 duplicate (freed), -ENOSPC budget/bytes exhausted (freed), -ENOMEM. */
static int line_keep(pt_ctx *x, pt_line *l) {
    if (id_has(x, l->id)) { free(l->doc); return 0; }
    if (x->n >= (size_t)g_lim.events_max || l->len > g_store_max || x->bytes > g_store_max - l->len) { free(l->doc); return -ENOSPC; }
    if (x->n == x->cap) {
        size_t nc = x->cap ? x->cap * 2 : 64;
        pt_line *p = realloc(x->ln, nc * sizeof *p);
        if (!p) { free(l->doc); return -ENOMEM; }
        x->ln = p; x->cap = nc;
    }
    (void)id_add(x, l->id);
    x->bytes += l->len;
    x->ln[x->n++] = *l;
    return 1;
}

static void ctx_free(pt_ctx *x) {
    for (size_t i = 0; i < x->n; i++) free(x->ln[i].doc);
    free(x->ln);
    free(x->ids);
    free(x->used);
    ks_free(&x->keys);
}

/* proj NULL: the standard event projection. */
static int run_find(pt_ctx *x, const bson_t *f, const bson_t *sort, const bson_t *pj, mongo_doc_cb cb, void *ud) {
    bson_t proj;
    bson_init(&proj);
    int rc = pj ? 0 : pt_build_projection(&proj);
    if (rc == 0) rc = mongo_find_ex(x->c, g_coll, f, sort, pj ? pj : &proj, 0, PT_QUERY_MS, cb, ud);
    bson_free(&proj);
    if (rc == 0 && x->err) rc = x->err;
    return rc;
}

/* ------------------------------------------------------------------ chain helpers */

/* Calls fn for every chain element of an exec line with its key and depth (depth -1 if absent). Stops on nonzero. */
typedef int (*chain_fn)(void *ud, str_t key, int64_t depth);
static int chain_each(const pt_ctx *x, const pt_line *l, chain_fn fn, void *ud) {
    bson_iter it, el;
    const uint8_t *a, *e;
    size_t an, en;
    if (bson_find(l->body, l->blen, x->p_chain, &it) != 1 || it.type != BSON_T_ARRAY || bson_iter_doc(&it, &a, &an) != 0)
        return 0;
    if (bson_iter_init(&el, a, an) != 0) return 0;
    int r, n = 0;
    while ((r = bson_iter_next(&el)) > 0 && n++ < PT_DEPTH_MAX) {
        if (el.type != BSON_T_DOC || bson_iter_doc(&el, &e, &en) != 0) continue;
        str_t k;
        if (!key_at(e, en, x->p_node, &k)) continue;
        int64_t d = -1;
        bson_iter di;
        if (x->p_depth && bson_find(e, en, x->p_depth, &di) == 1 && bson_iter_as_int64(&di, &d) != 0) d = -1;
        int s = fn(ud, k, d);
        if (s) return s;
    }
    return 0;
}

typedef struct { str_t want; int64_t want_depth; int64_t found_depth; char *out; int hit; } depth_q;

static int find_depth_cb(void *ud, str_t k, int64_t d) {   /* depth of key `want` */
    depth_q *q = ud;
    if (d >= 0 && k.n == q->want.n && !memcmp(k.p, q->want.p, k.n)) { q->found_depth = d; return 1; }
    return 0;
}

static int key_at_depth_cb(void *ud, str_t k, int64_t d) {   /* key at depth want_depth */
    depth_q *q = ud;
    if (d == q->want_depth) { memcpy(q->out, k.p, k.n); q->out[k.n] = 0; q->hit = 1; return 1; }
    return 0;
}

/* Lines of the cluster assembled around line a (a itself and the parts anchored to it). */
static int in_cluster(const pt_ctx *x, size_t i, size_t a) {
    return i == a || x->ln[i].anchor == (long)a || (x->ln[a].anchor >= 0 && (x->ln[i].anchor == x->ln[a].anchor ||
                                                                            (long)i == x->ln[a].anchor));
}

/* Key at `depth` in the cluster of line a; 1 found (written to out). */
static int cluster_key_at(const pt_ctx *x, size_t a, int64_t depth, char *out) {
    depth_q q = { .want_depth = depth, .out = out };
    for (size_t i = 0; i < x->n && !q.hit; i++)
        if (x->ln[i].exec && in_cluster(x, i, a)) (void)chain_each(x, &x->ln[i], key_at_depth_cb, &q);
    return q.hit;
}

/* Parent of the focus: in any exec cluster holding the focus at depth d, the key at depth d + 1. */
static void derive_parent(pt_ctx *x) {
    str_t f = { x->focus, strlen(x->focus) };
    for (size_t i = 0; i < x->n && !x->parent[0]; i++) {
        if (!x->ln[i].exec) continue;
        depth_q q = { .want = f, .found_depth = -1 };
        (void)chain_each(x, &x->ln[i], find_depth_cb, &q);
        if (q.found_depth >= 0 && q.found_depth < PT_DEPTH_MAX) (void)cluster_key_at(x, i, q.found_depth + 1, x->parent);
    }
}

static int add_key_cb(void *ud, str_t k, int64_t d) {
    (void)d;
    pt_ctx *x = ud;
    int r = ks_add(&x->keys, k.p, k.n);
    if (r == -ENOSPC) { x->trunc[CAT_ACT]++; return 1; }
    if (r < 0) { x->err = r; return 1; }
    return 0;
}

/* Every node key in view: chain keys and self keys of the kept exec lines. */
static void collect_keys(pt_ctx *x) {
    if (ks_add(&x->keys, x->focus, strlen(x->focus)) == -ENOMEM) { x->err = -ENOMEM; return; }
    for (size_t i = 0; i < x->n && !x->err; i++) {
        if (!x->ln[i].exec) continue;
        str_t k;
        if (key_at(x->ln[i].body, x->ln[i].blen, x->p_self, &k) && add_key_cb(x, k, 0)) return;
        if (chain_each(x, &x->ln[i], add_key_cb, x)) return;
    }
}

/* ------------------------------------------------------------------ (a)/(d) parts */

/* Step 1 of the parts lookup: a candidate holds only what choosing needs (no body copy). */
typedef struct { uint8_t id[12]; int64_t t, part; uint32_t gi, kn; char *k; } pt_cand;
typedef struct { pt_ctx *x; const pt_val *g; size_t ng; pt_cand *c; size_t n, cap, max, bytes; int over; } cand_ctx;

static int cand_cb(const uint8_t *doc, size_t len, void *ud) {
    cand_ctx *cc = ud;
    pt_ctx *x = cc->x;
    bson_iter it;
    const uint8_t *o, *b;
    size_t bl;
    pt_cand c = { .part = -1 };
    if (bson_find(doc, len, "_id", &it) != 1 || bson_iter_oid(&it, &o) != 0) return 0;
    memcpy(c.id, o, 12);
    if (id_has(x, c.id)) return 0;
    if (bson_find(doc, len, "received_at", &it) != 1 || bson_iter_datetime(&it, &c.t) != 0) return 0;
    if (!body_of(doc, len, &b, &bl) || !host_ok(x, b, bl)) return 0;
    pt_val v;
    if (bson_find(b, bl, x->p_group, &it) != 1 || pt_val_from_iter(&it, &v) != 0) return 0;   /* array/doc group: never */
    size_t gi = 0;
    while (gi < cc->ng && !pt_val_eq(&cc->g[gi], &v)) gi++;
    if (gi == cc->ng) return 0;
    c.gi = (uint32_t)gi;
    int64_t p;
    if (x->p_index && bson_find(b, bl, x->p_index, &it) == 1 && bson_iter_as_int64(&it, &p) == 0) c.part = p;
    str_t k = { "", 0 };
    if (x->p_self && bson_find(b, bl, x->p_self, &it) == 1 && !key_at(b, bl, x->p_self, &k)) return 0;   /* bad self key */
    size_t need = sizeof c + k.n;   /* x->bytes <= g_store_max always (line_keep) */
    if (cc->n >= cc->max || need > g_store_max - x->bytes - cc->bytes) { cc->over = 1; return 1; }
    if (cc->n == cc->cap) {
        size_t nc = cc->cap ? cc->cap * 2 : 64;
        pt_cand *q = realloc(cc->c, nc * sizeof *q);
        if (!q) { x->err = -ENOMEM; return 1; }
        cc->c = q; cc->cap = nc;
    }
    if (k.n) {
        if (!(c.k = malloc(k.n))) { x->err = -ENOMEM; return 1; }
        memcpy(c.k, k.p, k.n);
        c.kn = (uint32_t)k.n;
    }
    cc->bytes += need;
    cc->c[cc->n++] = c;
    return 0;
}

/* Adds body.<rel> to a projection unless already there. 0 added/dup, 1 overlaps another path, -EINVAL. */
static int proj_add(bson_t *p, char (*seen)[PT_PATH_MAX], int *ns, const char *rel) {
    char path[PT_PATH_MAX];
    if (!rel) return 0;
    if (pt_body_path(path, rel, NULL) != 0) return -EINVAL;
    size_t n = strlen(path);
    for (int i = 0; i < *ns; i++) {
        size_t m = strlen(seen[i]);
        if (m == n && !memcmp(seen[i], path, n)) return 0;
        size_t s = m < n ? m : n;
        if (!memcmp(seen[i], path, s) && (m < n ? path[m] : seen[i][n]) == '.') return 1;   /* Mongo: path collision */
    }
    memcpy(seen[(*ns)++], path, n + 1);
    bson_append_int32(p, path, 1);
    return 0;
}

/* {_id, received_at, body.<group>, body.<index>, body.<self>, body.<host>}; overlapping paths fall back to the whole
 * body (still parsed in place, never copied). */
static int cand_projection(const pt_ctx *x, bson_t *p) {
    char seen[4][PT_PATH_MAX];
    const char *rel[4] = { x->p_group, x->p_index, x->p_self, x->sc.has_host ? x->p_host : NULL };
    int ns = 0, col = 0;
    bson_append_int32(p, "_id", 1);
    bson_append_int32(p, "received_at", 1);
    for (int i = 0; i < 4; i++) {
        int r = proj_add(p, seen, &ns, rel[i]);
        if (r < 0) return r;
        col |= r;
    }
    if (col) {
        bson_free(p);
        bson_init(p);
        bson_append_int32(p, "_id", 1);
        bson_append_int32(p, "received_at", 1);
        bson_append_int32(p, "body", 1);
    }
    return bson_finish(p);
}

typedef struct { size_t anchor; int64_t part, dt; size_t cand; } assign_t;

static int assign_cmp(const void *a, const void *b) {
    const assign_t *p = a, *q = b;
    if (p->anchor != q->anchor) return p->anchor < q->anchor ? -1 : 1;
    if (p->part != q->part) return p->part < q->part ? -1 : 1;
    if (p->dt != q->dt) return p->dt < q->dt ? -1 : 1;
    return p->cand < q->cand ? -1 : p->cand > q->cand;
}

typedef struct { uint8_t id[12]; size_t anchor; } pt_win;

static int win_cmp(const void *a, const void *b) { return memcmp(((const pt_win *)a)->id, ((const pt_win *)b)->id, 12); }

typedef struct { pt_ctx *x; const pt_win *w; size_t nw; int full; } win_ctx;

/* Step 2: a chosen part, fetched whole. */
static int win_cb(const uint8_t *doc, size_t len, void *ud) {
    win_ctx *wc = ud;
    pt_ctx *x = wc->x;
    pt_line l;
    int rc = line_make(doc, len, &l);
    if (rc == -ENOMEM) { x->err = rc; return 1; }
    if (rc != 0) return 0;
    pt_win key;
    memcpy(key.id, l.id, 12);
    const pt_win *w = bsearch(&key, wc->w, wc->nw, sizeof *wc->w, win_cmp);
    if (!w || !host_ok(x, l.body, l.blen)) { free(l.doc); return 0; }
    l.cat = CAT_PARTS;
    l.exec = schema_cond_eval(x->s, SCHEMA_COND_EXEC, l.body, l.blen);
    l.anchor = (long)w->anchor;
    rc = line_keep(x, &l);
    if (rc == -ENOSPC) { wc->full = 1; return 1; }
    if (rc < 0) { x->err = rc; return 1; }
    return 0;
}

static int group_of(const pt_ctx *x, const pt_line *l, pt_val *v) {
    bson_iter it;
    return x->p_group && bson_find(l->body, l->blen, x->p_group, &it) == 1 && pt_val_from_iter(&it, v) == 0;
}

static int64_t part_of(const pt_ctx *x, const pt_line *l) {
    bson_iter it;
    int64_t p;
    if (x->p_index && bson_find(l->body, l->blen, x->p_index, &it) == 1 && bson_iter_as_int64(&it, &p) == 0) return p;
    return -1;
}

/* Chooses winners among cc's candidates for anchors ln[first..last) and fetches them whole. 0 or <0. */
static int parts_choose(pt_ctx *x, cand_ctx *cc, size_t first, size_t last) {
    const int64_t w = (int64_t)g_lim.window_s * 1000;
    size_t nanc = last - first;
    int64_t *ag = malloc(nanc * sizeof *ag);   /* anchor's group index, -1 = not an anchor */
    assign_t *as = malloc(cc->n * sizeof *as);
    pt_win *wv = NULL;
    int rc = ag && as ? 0 : -ENOMEM;
    size_t na = 0, nw = 0;
    for (size_t j = 0; rc == 0 && j < nanc; j++) {
        pt_val v;
        ag[j] = -1;
        if (!x->ln[first + j].exec || !group_of(x, &x->ln[first + j], &v)) continue;
        for (size_t g = 0; g < cc->ng; g++) if (pt_val_eq(&cc->g[g], &v)) { ag[j] = (int64_t)g; break; }
    }
    for (size_t i = 0; rc == 0 && i < cc->n; i++) {
        const pt_cand *c = &cc->c[i];
        int64_t best = INT64_MAX;
        size_t ba = 0;
        for (size_t j = first; j < last; j++) {
            str_t ak;
            if (ag[j - first] != (int64_t)c->gi) continue;
            if (c->kn && key_at(x->ln[j].body, x->ln[j].blen, x->p_self, &ak) && (ak.n != c->kn || memcmp(ak.p, c->k, ak.n)))
                continue;   /* a seq reused after a reload */
            int64_t dt = c->t > x->ln[j].t ? c->t - x->ln[j].t : x->ln[j].t - c->t;
            if (dt <= w && dt < best) { best = dt; ba = j; }
        }
        if (best == INT64_MAX) continue;
        if (c->part >= 0 && c->part == part_of(x, &x->ln[ba])) continue;   /* the anchor's own part index: another exec */
        as[na++] = (assign_t){ ba, c->part, best, i };
    }
    if (rc == 0 && na) {
        qsort(as, na, sizeof *as, assign_cmp);
        if (!(wv = malloc(na * sizeof *wv))) rc = -ENOMEM;
    }
    for (size_t i = 0; rc == 0 && i < na; i++) {
        if (i && as[i].anchor == as[i - 1].anchor && as[i].part == as[i - 1].part && as[i].part >= 0) continue;
        memcpy(wv[nw].id, cc->c[as[i].cand].id, 12);
        wv[nw++].anchor = as[i].anchor;
    }
    size_t room = (size_t)g_lim.events_max > x->n ? (size_t)g_lim.events_max - x->n : 0;
    if (nw > room) { nw = room; x->trunc[CAT_PARTS]++; }
    if (rc == 0 && nw) {
        qsort(wv, nw, sizeof *wv, win_cmp);
        win_ctx wc = { .x = x, .w = wv, .nw = nw };
        uint8_t ids[PT_IN_CHUNK][12];
        for (size_t j = 0; rc == 0 && !wc.full && j < nw;) {
            size_t m = 0;
            for (; j < nw && m < PT_IN_CHUNK; j++) memcpy(ids[m++], wv[j].id, 12);
            bson_t f;
            bson_init(&f);
            rc = build_ids(&f, &x->sc, (const uint8_t (*)[12])ids, m);
            if (rc == 0) rc = run_find(x, &f, NULL, NULL, win_cb, &wc);
            bson_free(&f);
        }
        if (wc.full) x->trunc[CAT_PARTS]++;
    }
    free(ag);
    free(as);
    free(wv);
    return rc;
}

/* For anchors ln[a0..a1) that are exec lines with a group value: fetch the candidate parts ($in ≤ PT_IN_CHUNK groups,
 * received_at within ±window of the chunk's anchors) projected to the choosing fields, give each candidate to the
 * same-group anchor nearest in time (within the window; a candidate whose self key differs from the anchor's is
 * refused), keep the nearest candidate per (anchor, part index), then fetch those winners whole. 0 or <0 (fatal). */
static int fetch_parts(pt_ctx *x, size_t a0, size_t a1) {
    if (!x->p_group) return 0;
    const int64_t w = (int64_t)g_lim.window_s * 1000;
    size_t a = a0;
    int rc = 0;
    while (rc == 0 && a < a1) {
        pt_val g[PT_IN_CHUNK];
        size_t ng = 0, first = a;
        int64_t lo = INT64_MAX, hi = INT64_MIN;
        for (; a < a1 && ng < PT_IN_CHUNK; a++) {
            pt_val v;
            if (!x->ln[a].exec || !group_of(x, &x->ln[a], &v)) continue;
            size_t j = 0;
            while (j < ng && !pt_val_eq(&g[j], &v)) j++;
            if (j == ng) g[ng++] = v;
            if (x->ln[a].t < lo) lo = x->ln[a].t;
            if (x->ln[a].t > hi) hi = x->ln[a].t;
        }
        if (!ng) continue;
        size_t last = a;
        size_t room = (size_t)g_lim.events_max > x->n ? (size_t)g_lim.events_max - x->n : 0;
        cand_ctx cc = { .x = x, .g = g, .ng = ng, .max = room + (last - first) + 1 };
        bson_t f, proj;
        bson_init(&f);
        bson_init(&proj);
        rc = pt_build_parts(&f, &x->sc, x->group, g, ng, lo - w, hi + w);
        if (rc == 0) rc = cand_projection(x, &proj);
        if (rc == 0) rc = run_find(x, &f, NULL, &proj, cand_cb, &cc);
        bson_free(&f);
        bson_free(&proj);
        if (cc.over) x->trunc[CAT_PARTS]++;
        if (rc == 0 && cc.n) rc = parts_choose(x, &cc, first, last);
        for (size_t i = 0; i < cc.n; i++) free(cc.c[i].k);
        free(cc.c);
    }
    return rc;
}

/* ------------------------------------------------------------------ (b)/(c) chain queries */

typedef struct { pt_ctx *x; int cat; int kept, max, full; } chain_ctx;

static int chain_cb(const uint8_t *doc, size_t len, void *ud) {
    chain_ctx *cc = ud;
    pt_line l;
    int rc = line_make(doc, len, &l);
    if (rc == -ENOMEM) { cc->x->err = rc; return 1; }
    if (rc != 0) return 0;
    if (id_has(cc->x, l.id) || !host_ok(cc->x, l.body, l.blen) ||
        !schema_cond_eval(cc->x->s, SCHEMA_COND_EXEC, l.body, l.blen)) { free(l.doc); return 0; }
    if (cc->kept >= cc->max) { free(l.doc); cc->full = 1; return 1; }
    l.cat = cc->cat;
    l.exec = 1;
    rc = line_keep(cc->x, &l);
    if (rc == -ENOSPC) { cc->full = 1; return 1; }
    if (rc < 0) { cc->x->err = rc; return 1; }
    cc->kept += rc;
    return 0;
}

/* Descendants: chain contains key. Siblings: chain holds key (the parent) at depth 1, newest first; without a depth
 * path in the schema, any chain containing the parent (the D69 literal). */
static int fetch_chain(pt_ctx *x, const char *key, int cat, int max) {
    const char *keys[1] = { key };
    bson_t f, sort;
    bson_init(&f);
    bson_init(&sort);
    bson_append_int32(&sort, "received_at", -1);
    chain_ctx cc = { .x = x, .cat = cat, .max = max };
    int sib = cat == CAT_SIB;
    int rc = sib && x->p_depth ? pt_build_siblings(&f, &x->sc, x->chain, x->p_node, x->p_depth, key)
                               : pt_build_keys(&f, &x->sc, x->chain_key, keys, 1);
    if (rc == 0) rc = bson_finish(&sort);
    if (rc == 0) rc = run_find(x, &f, sib ? &sort : NULL, NULL, chain_cb, &cc);
    bson_free(&f);
    bson_free(&sort);
    if (cc.full) x->trunc[cat]++;
    return rc;
}

/* ------------------------------------------------------------------ (e) activity */

typedef struct { uint8_t id[12]; uint32_t slot, rank; } act_cand;
typedef struct { pt_ctx *x; act_cand *c; size_t n, cap; int over; } agg_ctx;

static int act_rank_cmp(const void *a, const void *b) {
    const act_cand *p = a, *q = b;
    if (p->rank != q->rank) return p->rank < q->rank ? -1 : 1;
    return p->slot < q->slot ? -1 : p->slot > q->slot;
}

/* One aggregate row: {_id: <node key>, g: [[ids of one event type, oldest first], ...]}. The ids are taken
 * round-robin over the event types (rank = position in that order), so a later cut is fair within the node too. */
static int agg_cb(const uint8_t *doc, size_t len, void *ud) {
    agg_ctx *ac = ud;
    pt_ctx *x = ac->x;
    str_t k;
    long slot;
    bson_iter it, gi, ai[PT_ETYPE_MAX];
    const uint8_t *ga, *arr;
    size_t gl, al;
    int done[PT_ETYPE_MAX], r;
    if (!key_at(doc, len, "_id", &k) || (slot = ks_find(&x->keys, k.p, k.n)) < 0) return 0;
    if (bson_find(doc, len, "g", &it) != 1 || it.type != BSON_T_ARRAY || bson_iter_doc(&it, &ga, &gl) != 0 ||
        bson_iter_init(&gi, ga, gl) != 0) return 0;
    size_t na = 0;
    while (na < PT_ETYPE_MAX && (r = bson_iter_next(&gi)) > 0)
        if (gi.type == BSON_T_ARRAY && bson_iter_doc(&gi, &arr, &al) == 0 && bson_iter_init(&ai[na], arr, al) == 0)
            done[na++] = 0;
    uint32_t rank = 0;
    for (size_t live = na; live > 0;) {
        for (size_t j = 0; j < na; j++) {
            if (done[j]) continue;
            const uint8_t *o = NULL;
            while ((r = bson_iter_next(&ai[j])) > 0 && bson_iter_oid(&ai[j], &o) != 0) o = NULL;
            if (r <= 0 || !o) { done[j] = 1; live--; continue; }
            if (id_has(x, o)) continue;
            if (ac->n >= PT_ACT_CAND_MAX) { ac->over = 1; return 1; }
            if (ac->n == ac->cap) {
                size_t nc = ac->cap ? ac->cap * 2 : 256;
                act_cand *q = realloc(ac->c, nc * sizeof *q);
                if (!q) { x->err = -ENOMEM; return 1; }
                ac->c = q; ac->cap = nc;
            }
            act_cand *c = &ac->c[ac->n++];
            memcpy(c->id, o, 12);
            c->slot = (uint32_t)slot;
            c->rank = rank++;
        }
    }
    return 0;
}

/* [{$match: scope + {<path>: {$in: keys}}},
 *  {$group: {_id: {k: "$<path>", e: "$body.<event type>"}, ids: {$topN: {n: act_max, sortBy: {received_at: 1, _id: 1},
 *                                                                        output: "$_id"}}}},
 *  {$group: {_id: "$_id.k", g: {$topN: {n: PT_ETYPE_MAX, sortBy: {"_id.e": 1}, output: "$ids"}}}}] */
static int build_act_pipeline(bson_t *p, const pt_ctx *x, const char *path, const char *const *keys, size_t n) {
    char kx[PT_PATH_MAX + 2], ex[PT_PATH_MAX + 2], ep[PT_PATH_MAX];
    int has_e = x->p_etype && pt_body_path(ep, x->p_etype, NULL) == 0;
    snprintf(kx, sizeof kx, "$%s", path);
    if (has_e) snprintf(ex, sizeof ex, "$%s", ep);
    bson_t m;
    bson_init(&m);
    int rc = pt_build_keys(&m, &x->sc, path, keys, n);
    if (rc == 0) {
        bson_append_doc_begin(p, "0");
        bson_append_raw_doc(p, "$match", BSON_T_DOC, bson_data(&m), bson_len(&m));
        bson_append_doc_end(p);
        bson_append_doc_begin(p, "1");
        bson_append_doc_begin(p, "$group");
        bson_append_doc_begin(p, "_id");
        bson_append_cstr(p, "k", kx);
        if (has_e) bson_append_cstr(p, "e", ex);
        bson_append_doc_end(p);
        bson_append_doc_begin(p, "ids");
        bson_append_doc_begin(p, "$topN");
        bson_append_int32(p, "n", g_lim.act_max + 1);   /* +1: the extra line flags truncation */
        bson_append_doc_begin(p, "sortBy");
        bson_append_int32(p, "received_at", 1);
        bson_append_int32(p, "_id", 1);
        bson_append_doc_end(p);
        bson_append_cstr(p, "output", "$_id");
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        bson_append_doc_begin(p, "2");
        bson_append_doc_begin(p, "$group");
        bson_append_cstr(p, "_id", "$_id.k");
        bson_append_doc_begin(p, "g");
        bson_append_doc_begin(p, "$topN");
        bson_append_int32(p, "n", PT_ETYPE_MAX);
        bson_append_doc_begin(p, "sortBy");
        bson_append_int32(p, "_id.e", 1);
        bson_append_doc_end(p);
        bson_append_cstr(p, "output", "$ids");
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        bson_append_doc_end(p);
        rc = bson_finish(p);
    }
    bson_free(&m);
    return rc;
}

typedef struct { pt_ctx *x; const char *kpath; int *cnt; size_t nkinds; int full; } actf_ctx;

/* A candidate activity line, fetched whole: kept if it is a non-exec line of a kind keyed by kpath, of a node in view,
 * and its (node, kind) count is under act_max. */
static int actf_cb(const uint8_t *doc, size_t len, void *ud) {
    actf_ctx *fc = ud;
    pt_ctx *x = fc->x;
    pt_line l;
    int rc = line_make(doc, len, &l);
    if (rc == -ENOMEM) { x->err = rc; return 1; }
    if (rc != 0) return 0;
    str_t k;
    long slot;
    if (id_has(x, l.id) || !host_ok(x, l.body, l.blen) || schema_cond_eval(x->s, SCHEMA_COND_EXEC, l.body, l.blen) ||
        !key_at(l.body, l.blen, fc->kpath, &k) || (slot = ks_find(&x->keys, k.p, k.n)) < 0) { free(l.doc); return 0; }
    size_t kind = fc->nkinds;
    for (size_t i = 0; i < fc->nkinds && kind == fc->nkinds; i++) {
        const char *kp = schema_activity_key(x->s, i);
        if (kp && !strcmp(kp, fc->kpath) && schema_cond_eval(x->s, SCHEMA_COND_ACTIVITY0 + (int)i, l.body, l.blen)) kind = i;
    }
    if (kind == fc->nkinds) { free(l.doc); return 0; }
    int *cn = &fc->cnt[(size_t)slot * fc->nkinds + kind];
    if (*cn >= g_lim.act_max) {
        if (*cn == g_lim.act_max) { x->trunc[CAT_ACT]++; (*cn)++; }   /* once per (node, kind) */
        free(l.doc);
        return 0;
    }
    l.cat = CAT_ACT;
    rc = line_keep(x, &l);
    if (rc == -ENOSPC) { fc->full = 1; return 1; }
    if (rc < 0) { x->err = rc; return 1; }
    *cn += rc;
    return 0;
}

/* Per distinct activity key path, per $in chunk of node keys: aggregate candidate ids, then fetch them whole in
 * round-robin order over nodes, within the key path's scan budget. A cap hit or a timed-out aggregate flags
 * truncated.activity and moves on; only the overall events/bytes cap ends the step. */
static int fetch_activity(pt_ctx *x) {
    size_t na = schema_activity_count(x->s);
    if (!na || !x->keys.n) return 0;
    int *cnt = calloc(x->keys.cap * na, sizeof *cnt);
    if (!cnt) return -ENOMEM;
    int rc = 0, stop = 0;
    for (size_t i = 0; rc == 0 && !stop && i < na; i++) {
        const char *kp = schema_activity_key(x->s, i);
        int dup = 0;
        for (size_t j = 0; j < i && !dup; j++) { const char *o = schema_activity_key(x->s, j); dup = o && kp && !strcmp(o, kp); }
        char path[PT_PATH_MAX];
        if (dup || !kp || pt_body_path(path, kp, NULL) != 0) continue;
        size_t budget = (size_t)g_lim.events_max * PT_SCAN_MULT;
        for (size_t c0 = 0; rc == 0 && !stop && c0 < x->keys.n; c0 += PT_IN_CHUNK) {
            if (!budget) { x->trunc[CAT_ACT]++; break; }
            const char *keys[PT_IN_CHUNK];
            size_t n = 0;
            for (size_t j = c0; j < x->keys.n && n < PT_IN_CHUNK; j++) keys[n++] = x->keys.t[x->keys.order[j]].k;
            agg_ctx ag = { .x = x };
            bson_t pl;
            bson_init(&pl);
            rc = build_act_pipeline(&pl, x, path, keys, n);
            if (rc == 0) rc = mongo_aggregate(x->c, g_coll, &pl, PT_QUERY_MS, agg_cb, &ag);
            bson_free(&pl);
            if (rc == 0 && x->err) rc = x->err;
            if (rc == -EIO && mongo_is_open(x->c) && mongo_last_code(x->c) == 50) {   /* maxTimeMS: flag, next chunk */
                x->trunc[CAT_ACT]++;
                rc = 0;
                free(ag.c);
                continue;
            }
            if (ag.over) x->trunc[CAT_ACT]++;
            if (rc == 0 && ag.n) {
                qsort(ag.c, ag.n, sizeof *ag.c, act_rank_cmp);
                size_t lim = ag.n < budget ? ag.n : budget;
                if (lim < ag.n) x->trunc[CAT_ACT]++;
                actf_ctx fc = { .x = x, .kpath = kp, .cnt = cnt, .nkinds = na };
                uint8_t ids[PT_IN_CHUNK][12];
                for (size_t j = 0; rc == 0 && !fc.full && j < lim;) {
                    size_t m = 0;
                    for (; j < lim && m < PT_IN_CHUNK; j++) memcpy(ids[m++], ag.c[j].id, 12);
                    bson_t f;
                    bson_init(&f);
                    rc = build_ids(&f, &x->sc, (const uint8_t (*)[12])ids, m);
                    if (rc == 0) rc = run_find(x, &f, NULL, NULL, actf_cb, &fc);
                    bson_free(&f);
                }
                budget -= lim;
                if (fc.full) { x->trunc[CAT_ACT]++; stop = 1; }
            }
            free(ag.c);
        }
    }
    free(cnt);
    return rc;
}

/* ------------------------------------------------------------------ handler */

typedef struct { pt_line l; int found; int err; } one_ctx;

static int one_cb(const uint8_t *doc, size_t len, void *ud) {
    one_ctx *o = ud;
    bson_iter it;
    str_t cat;
    o->found = 1;
    if (bson_find(doc, len, "category", &it) != 1 || bson_iter_utf8(&it, &cat) != 0 || !str_eq(cat, "endpoint")) return 1;
    int rc = line_make(doc, len, &o->l);
    if (rc == -ENOMEM) o->err = rc;
    return 1;
}

static int send_json(http_resp *resp, int status, buf_t *b) {
    int rc = resp_json(resp, status, (const char *)b->p, b->len);
    buf_free(b);
    return rc;
}

/* 422 {"error":"no_tree","schema":id|null[,"reason":r]}. */
static int no_tree(http_resp *resp, const schema_t *s, const char *reason) {
    buf_t b = { 0 };
    int rc = buf_append_str(&b, "{\"error\":\"no_tree\",\"schema\":");
    if (rc == 0) rc = s ? json_write_str(&b, schema_id(s), strlen(schema_id(s))) : buf_append_str(&b, "null");
    if (rc == 0 && reason) rc = buf_append_str(&b, ",\"reason\":");
    if (rc == 0 && reason) rc = json_write_str(&b, reason, strlen(reason));
    if (rc == 0) rc = buf_append_byte(&b, '}');
    if (rc != 0) { buf_free(&b); return -ENOMEM; }
    return send_json(resp, 422, &b);
}

static int parse_query(str_t q, uint8_t oid[12]) {
    return q.n == 30 && !memcmp(q.p, "event=", 6) && bson_oid_from_hex(q.p + 6, 24, oid) == 0 ? 0 : -EINVAL;
}

static int render(const pt_ctx *x, buf_t *b) {
    char h[25];
    int rc = buf_append_str(b, "{\"schema\":");
    if (!rc) rc = json_write_str(b, schema_id(x->s), strlen(schema_id(x->s)));
    if (!rc) { char v[24]; snprintf(v, sizeof v, ",\"schema_version\":%d", schema_version(x->s)); rc = buf_append_str(b, v); }
    if (!rc) rc = buf_append_str(b, ",\"os\":");
    if (!rc) { const char *os = schema_os(x->s); rc = os ? json_write_str(b, os, strlen(os)) : buf_append_str(b, "null"); }
    if (!rc) rc = buf_append_str(b, ",\"focus\":");
    if (!rc) rc = json_write_str(b, x->focus, strlen(x->focus));
    bson_oid_to_hex(x->sc.webhook, h);
    if (!rc) rc = buf_append_str(b, ",\"webhook_id\":\"");
    if (!rc) rc = buf_append_str(b, h);
    if (!rc) rc = buf_append_str(b, x->sc.has_host ? "\",\"host_scoped\":true,\"events\":[" : "\",\"host_scoped\":false,\"events\":[");
    int trunc[CAT_N];
    memcpy(trunc, x->trunc, sizeof trunc);
    size_t emitted = 0;
    for (size_t i = 0; rc == 0 && i < x->n; i++) {
        const pt_line *l = &x->ln[i];
        size_t mark = b->len;
        char t[32];
        /* response cap: the focus line always goes out; any other line only if it fits (pre-checked on its stored
         * size, re-checked after rendering), else it is skipped and its own category flagged */
        if (i && (l->blen > g_out_max - 512 || b->len > g_out_max - 512 - l->blen)) { trunc[l->cat]++; continue; }
        if (emitted) rc = buf_append_byte(b, ',');
        bson_oid_to_hex(l->id, h);
        if (!rc) rc = buf_append_str(b, "{\"id\":\"");
        if (!rc) rc = buf_append_str(b, h);
        snprintf(t, sizeof t, "\",\"received_at\":%lld", (long long)l->t);
        if (!rc) rc = buf_append_str(b, t);
        bson_oid_to_hex(x->sc.webhook, h);
        if (!rc) rc = buf_append_str(b, ",\"webhook_id\":\"");
        if (!rc) rc = buf_append_str(b, h);
        if (!rc) rc = buf_append_str(b, "\",\"body\":");
        if (!rc) rc = bson_to_json(b, l->body, l->blen);
        if (!rc) rc = buf_append_byte(b, '}');
        if (rc == -EBADMSG) { b->len = mark; rc = 0; continue; }   /* unrenderable body: drop the line */
        if (!rc && i && b->len > g_out_max - 256) { b->len = mark; trunc[l->cat]++; continue; }
        if (!rc) emitted++;
    }
    if (!rc) rc = buf_append_byte(b, ']');
    int any = 0;
    for (int c = 1; c < CAT_N; c++) any |= trunc[c] != 0;
    if (!rc && any) {
        char t[160];
        snprintf(t, sizeof t, ",\"truncated\":{\"%s\":%d,\"%s\":%d,\"%s\":%d,\"%s\":%d}", TRUNC_NAME[1], trunc[1],
                 TRUNC_NAME[2], trunc[2], TRUNC_NAME[3], trunc[3], TRUNC_NAME[4], trunc[4]);
        rc = buf_append_str(b, t);
    }
    if (!rc) rc = buf_append_byte(b, '}');
    return rc;
}

static int db_fail(http_resp *resp, mongo_conn *c, int rc) {
    siem_log("proctree query failed: %s (%s)", strerror(-rc), mongo_last_error(c));
    if (rc == -ENOMEM) return -ENOMEM;
    if (!mongo_is_open(c) || rc == -ETIMEDOUT || (rc == -EIO && mongo_last_code(c) == 50))
        return resp_error(resp, 503, "db_unavailable", "database unavailable");
    return resp_error(resp, 500, "internal", "internal error");
}

/* Steps (a)..(e) once the focus line is kept and paths are set. 0 ok (focus may still be empty), <0 db/alloc. */
static int gather(pt_ctx *x, int is_exec, const char *act_key) {
    int rc = 0;
    if (is_exec) {
        if ((rc = fetch_parts(x, 0, 1)) != 0) return rc;
        str_t k;
        if (key_at(x->ln[0].body, x->ln[0].blen, x->p_self, &k)) { memcpy(x->focus, k.p, k.n); x->focus[k.n] = 0; }
        else (void)cluster_key_at(x, 0, 0, x->focus);
    } else {
        snprintf(x->focus, sizeof x->focus, "%s", act_key);
    }
    if (!x->focus[0]) return 0;
    size_t b0 = x->n;
    if ((rc = fetch_chain(x, x->focus, CAT_DESC, g_lim.events_max)) != 0) return rc;
    if ((rc = fetch_parts(x, b0, x->n)) != 0) return rc;
    derive_parent(x);
    if (x->parent[0] && g_lim.sib_max > 0) {   /* 0 disables siblings */
        size_t c0 = x->n;
        if ((rc = fetch_chain(x, x->parent, CAT_SIB, g_lim.sib_max)) != 0) return rc;
        if ((rc = fetch_parts(x, c0, x->n)) != 0) return rc;
    }
    collect_keys(x);
    if (x->err) return x->err;
    return g_lim.act_max > 0 ? fetch_activity(x) : 0;   /* 0 disables activity */

}

int proctree_api(const http_req *req, http_resp *resp) {
    uint8_t oid[12];
    if (parse_query(req->query, oid) != 0) return resp_error(resp, 400, "bad_request", "invalid query");
    schema_registry_maybe_reload();
    mongo_conn *c = dbpool_get(2000);
    if (!c) return resp_error(resp, 503, "db_unavailable", "database unavailable");
    pt_ctx x;
    memset(&x, 0, sizeof x);
    x.c = c;
    int out = 0, rc;
    one_ctx o = { 0 };
    {   /* load the focus event */
        bson_t f;
        bson_init(&f);
        bson_append_oid(&f, "_id", oid);
        rc = bson_finish(&f);
        if (rc == 0) rc = run_find(&x, &f, NULL, NULL, one_cb, &o);
        bson_free(&f);
        if (rc == 0) rc = o.err;
    }
    const schema_t *s = NULL;
    if (rc != 0) { out = db_fail(resp, c, rc); goto done; }
    if (!o.found) { out = resp_error(resp, 404, "not_found", "not found"); goto done; }
    if (!o.l.doc) { out = no_tree(resp, NULL, NULL); goto done; }   /* not endpoint, or no body */
    if (!(s = schema_acquire_detect(o.l.body, o.l.blen))) { out = no_tree(resp, NULL, NULL); goto done; }
    x.s = s;
    x.p_chain = schema_path(s, SCHEMA_P_CHAIN);
    x.p_node = schema_path(s, SCHEMA_P_NODE_KEY);
    x.p_depth = schema_path(s, SCHEMA_P_CHAIN_DEPTH);
    x.p_self = schema_path(s, SCHEMA_P_SELF_KEY);
    x.p_group = schema_path(s, SCHEMA_P_PART_GROUP);
    x.p_index = schema_path(s, SCHEMA_P_PART_INDEX);
    x.p_etype = schema_path(s, SCHEMA_P_EVENT_TYPE);
    if (x.p_group && pt_body_path(x.group, x.p_group, NULL) != 0) x.p_group = NULL;
    if (!schema_has_process(s) || schema_process_model(s) != SCHEMA_MODEL_CHAIN ||
        pt_body_path(x.chain, x.p_chain, NULL) != 0 || pt_body_path(x.chain_key, x.p_chain, x.p_node) != 0) {
        out = no_tree(resp, s, NULL); goto done;
    }
    int is_exec = schema_cond_eval(s, SCHEMA_COND_EXEC, o.l.body, o.l.blen);
    char act_key[PT_KEY_MAX + 1] = "";
    if (!is_exec) {
        for (size_t i = 0, na = schema_activity_count(s); i < na && !act_key[0]; i++) {
            str_t k;
            if (schema_cond_eval(s, SCHEMA_COND_ACTIVITY0 + (int)i, o.l.body, o.l.blen) &&
                key_at(o.l.body, o.l.blen, schema_activity_key(s, i), &k)) { memcpy(act_key, k.p, k.n); act_key[k.n] = 0; }
        }
        if (!act_key[0]) { out = no_tree(resp, s, NULL); goto done; }
    }
    {   /* scope: webhook (+ host string when the event has one; any other non-null host type: bad_host) */
        bson_iter it;
        const uint8_t *w;
        const char *hp = schema_path(s, SCHEMA_P_HOST);
        if (bson_find(o.l.doc, o.l.len, "webhook_id", &it) != 1 || bson_iter_oid(&it, &w) != 0) {
            out = resp_error(resp, 500, "internal", "internal error"); goto done;
        }
        memcpy(x.sc.webhook, w, 12);
        x.p_host = hp;
        if (hp && bson_find(o.l.body, o.l.blen, hp, &it) == 1 && it.type != BSON_T_NULL) {
            str_t hv;
            if (it.type != BSON_T_UTF8 || bson_iter_utf8(&it, &hv) != 0 || hv.n > PT_KEY_MAX ||
                pt_body_path(x.sc.host_path, hp, NULL) != 0 || pt_val_from_iter(&it, &x.sc.host) != 0) {
                out = no_tree(resp, s, "bad_host"); goto done;
            }
            x.sc.has_host = 1;   /* host points into o.l.doc, which the context owns from here on */
        }
    }
    x.idcap = pow2_at_least((size_t)g_lim.events_max * 2 + 2);
    x.ids = calloc(x.idcap, 12);
    x.used = calloc(x.idcap, 1);
    if (!x.ids || !x.used || ks_init(&x.keys, (size_t)g_lim.events_max) != 0) { out = -ENOMEM; goto done; }
    o.l.cat = CAT_FOCUS;
    o.l.exec = is_exec;
    rc = line_keep(&x, &o.l);
    o.l.doc = NULL;
    if (rc == -ENOSPC) { out = no_tree(resp, s, "too_large"); goto done; }   /* the focus alone exceeds the store cap */
    if (rc < 0) { out = -ENOMEM; goto done; }
    rc = gather(&x, is_exec, act_key);
    if (rc != 0) { out = db_fail(resp, c, rc); goto done; }
    if (!x.focus[0]) { out = no_tree(resp, s, NULL); goto done; }
    {
        buf_t b = { 0 };
        rc = render(&x, &b);
        if (rc != 0) { buf_free(&b); out = rc == -ENOMEM ? -ENOMEM : resp_error(resp, 500, "internal", "internal error"); }
        else out = send_json(resp, 200, &b);
    }
done:
    free(o.l.doc);
    ctx_free(&x);
    if (s) schema_release(s);
    dbpool_put(c, !mongo_is_open(c));
    return out;
}
