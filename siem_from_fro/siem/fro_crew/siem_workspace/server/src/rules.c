/* rules.c — rules snapshot: build once per rule change, scans hold a refcounted pointer and never lock. OWNER: crew-1.
 * acquire/publish share one mutex so a reader can never ref a snapshot that is being freed; readers re-acquire
 * only when rules_gen() moves, so the hot path stays lock-free. */
#include "rules.h"
#include "bson.h"
#include "dbpool.h"
#include "hook.h"
#include "net.h"
#include "nosql.h"
#include "notify.h"
#include <stddef.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>

static const char *const CATS[] = { "network", "endpoint", "service", "third_party", "misc" };
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;       /* guards g_cur */
static pthread_mutex_t g_build = PTHREAD_MUTEX_INITIALIZER;      /* serializes rebuilds */
static rules_snap *g_cur;
static _Atomic uint64_t g_gen;
static _Atomic int g_count;

unsigned rules_cat_bit(const char *s, size_t n) {
    for (unsigned i = 0; i < SIEM_ARRAY_LEN(CATS); i++)
        if (strlen(CATS[i]) == n && memcmp(CATS[i], s, n) == 0) return 1u << i;
    return 0;
}

static void snap_free(rules_snap *s) { ac_free(s->ac); free(s->meta); free(s->term); free(s->src); free(s); }

void rules_release(rules_snap *s) {
    if (s && atomic_fetch_sub_explicit(&s->ref, 1, memory_order_acq_rel) == 1) snap_free(s);
}

rules_snap *rules_acquire(void) {
    pthread_mutex_lock(&g_lock);
    rules_snap *s = g_cur;
    if (s) atomic_fetch_add_explicit(&s->ref, 1, memory_order_relaxed);
    pthread_mutex_unlock(&g_lock);
    return s;
}

int rules_publish(ac_automaton *ac, rule_meta *meta, int n, rule_term *term, int nterms, uint8_t (*src)[12]) {
    rules_snap *s = calloc(1, sizeof *s);
    if (!s) return -ENOMEM;
    atomic_init(&s->ref, 1);   /* the reference g_cur owns */
    s->ac = ac; s->meta = meta; s->n = n; s->term = term; s->nterms = nterms; s->src = src;
    pthread_mutex_lock(&g_lock);
    rules_snap *old = g_cur;
    g_cur = s;
    atomic_store(&g_count, n);
    atomic_fetch_add(&g_gen, 1);
    pthread_mutex_unlock(&g_lock);
    rules_release(old);
    return 0;
}

int rules_loaded(void) { return atomic_load(&g_gen) != 0; }
uint64_t rules_gen(void) { return atomic_load_explicit(&g_gen, memory_order_acquire); }
int rules_count(void) { return atomic_load_explicit(&g_count, memory_order_relaxed); }

void rules_fini(void) {
    pthread_mutex_lock(&g_lock);
    rules_snap *old = g_cur;
    g_cur = NULL;
    atomic_store(&g_count, 0);
    pthread_mutex_unlock(&g_lock);
    rules_release(old);
}

int rules_compile(int hex, const char *p, size_t n, ac_rule *out, char *err, size_t errn) {
    int rc;
    if (hex) while (n && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) { p++; n--; }
    if (!hex || (n && p[0] == '{')) rc = ac_pattern_compile(p, n, out, err, errn);   /* braces tolerated */
    else {
        char *w = n < SIZE_MAX - 2 ? malloc(n + 2) : NULL;
        if (!w) { if (err && errn) snprintf(err, errn, "out of memory"); return -ENOMEM; }
        w[0] = '{'; memcpy(w + 1, p, n); w[n + 1] = '}';
        rc = ac_pattern_compile(w, n + 2, out, err, errn);
        free(w);
    }
    if (rc != 0) return rc;
    for (uint16_t i = 0; i < out->len; i++) if (out->mask[i]) return 0;
    ac_rule_free(out);   /* all wildcards: would match every event */
    if (err && errn) snprintf(err, errn, "pattern needs at least one literal byte");
    return -EINVAL;
}

int rules_terms_check(const str_t *present, int np, const str_t *absent, int na, char *err, size_t errn) {
    if (np < 1 || np > RULE_TERMS_MAX || na < 0 || na > RULE_TERMS_MAX) {
        if (err && errn) snprintf(err, errn, "need 1..%d present and 0..%d absent terms", RULE_TERMS_MAX, RULE_TERMS_MAX);
        return -EINVAL;
    }
    for (int i = 0; i < np + na; i++) {
        str_t t = i < np ? present[i] : absent[i - np];
        char e[96] = "";
        ac_rule r;
        int rc = -EINVAL;
        if (t.n < 1 || t.n > RULE_TERM_MAX_B || memchr(t.p, 0, t.n)) snprintf(e, sizeof e, "must be 1..%d bytes without NUL", RULE_TERM_MAX_B);
        else if ((rc = rules_compile(0, t.p, t.n, &r, e, sizeof e)) == 0) { ac_rule_free(&r); continue; }
        if (err && errn) snprintf(err, errn, "%s[%d]: %s", i < np ? "present" : "absent", i < np ? i : i - np, e);
        return rc;
    }
    return 0;
}

/* r/t: one entry per term (automaton pattern), n of cap; m: one per rule, nr of rcap; s: sources, ns of scap. */
typedef struct { ac_rule *r; rule_term *t; rule_meta *m; uint8_t (*s)[12]; int n, cap, nr, rcap, ns, scap, err; } load_ctx;

/* The UTF-8 strings of BSON array a (NULL = empty) into out; -1 if more than max or a non-string element. */
static int bson_strs(const uint8_t *a, size_t an, str_t *out, int max) {
    bson_iter it;
    int n = 0, r;
    if (!a) return 0;
    if (bson_iter_init(&it, a, an) != 0) return -1;
    while ((r = bson_iter_next(&it)) > 0) {
        if (n == max || bson_iter_utf8(&it, &out[n]) != 0) return -1;
        n++;
    }
    return r < 0 ? -1 : n;
}

static int load_cb(const uint8_t *doc, size_t len, void *ud) {
    load_ctx *l = ud;
    bson_iter it;
    str_t name = { "", 0 }, mode = { "", 0 }, pat = { "", 0 };
    const uint8_t *oid = NULL, *srcs = NULL, *pres = NULL, *abs = NULL;
    size_t srcn = 0, presn = 0, absn = 0;
    if (bson_iter_init(&it, doc, len) != 0) return 0;
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "pattern")) (void)bson_iter_utf8(&it, &pat);
        else if (!strcmp(it.key, "present")) (void)bson_iter_doc(&it, &pres, &presn);
        else if (!strcmp(it.key, "absent")) (void)bson_iter_doc(&it, &abs, &absn);
        else if (!strcmp(it.key, "sources")) (void)bson_iter_doc(&it, &srcs, &srcn);
    }
    int md = str_eq(mode, "basic") ? RULE_BASIC : str_eq(mode, "hex") ? RULE_HEX : str_eq(mode, "simple") ? RULE_SIMPLE : -1;
    if (r < 0 || !oid || md < 0) return 0;   /* nosql rules belong to the sweep thread */
    str_t terms[2 * RULE_TERMS_MAX];
    int np = 1, na = 0, k = 0;   /* legacy simple/hex = basic with present=[pattern] */
    if (md == RULE_BASIC) {
        np = bson_strs(pres, presn, terms, RULE_TERMS_MAX);
        na = np < 1 ? -1 : bson_strs(abs, absn, terms + np, RULE_TERMS_MAX);
    } else terms[0] = pat;
    char hex[7], err[96] = "bad present/absent arrays";
    oid_short(oid, hex);   /* logs carry ids of at most 6 chars */
    ac_rule ar[2 * RULE_TERMS_MAX];
    uint8_t src[RULE_SOURCES_MAX][12];
    int nsrc = rules_sources_from_bson(srcs, srcn, src);   /* D49: no sources (unmigrated or emptied) = never matches */
    int ok = name.n <= 128 && np >= 1 && na >= 0 && nsrc >= 1;
    if (!ok && name.n > 128) snprintf(err, sizeof err, "bad name");
    else if (!ok && nsrc < 1) snprintf(err, sizeof err, "no valid sources");
    for (; ok && k < np + na; k++)
        if (rules_compile(md == RULE_HEX, terms[k].p, terms[k].n, &ar[k], err, sizeof err) != 0) ok = 0;
    if (!ok) {
        if (k) k--;   /* the failed compile left ar[k] untouched */
        while (k--) ac_rule_free(&ar[k]);
        siem_log("rules: skipping rule %s: %s", hex, err);
        return 0;
    }
    int nt = np + na;
    while (l->n + nt > l->cap) {
        int nc = l->cap ? l->cap * 2 : 64;
        ac_rule *nr = l->cap < INT_MAX / 4 ? realloc(l->r, (size_t)nc * sizeof *nr) : NULL;
        if (nr) l->r = nr;
        rule_term *ntt = nr ? realloc(l->t, (size_t)nc * sizeof *ntt) : NULL;
        if (ntt) l->t = ntt;
        if (!ntt) goto oom;
        l->cap = nc;
    }
    if (l->nr == l->rcap) {
        int nc = l->rcap ? l->rcap * 2 : 64;
        rule_meta *nm = l->rcap < INT_MAX / 4 ? realloc(l->m, (size_t)nc * sizeof *nm) : NULL;
        if (!nm) goto oom;
        l->m = nm;
        l->rcap = nc;
    }
    if (l->ns + nsrc > l->scap) {
        int nc = l->scap ? l->scap * 2 : 1024;
        while (nc < l->ns + nsrc) nc *= 2;
        uint8_t (*ns)[12] = l->scap < INT_MAX / 8 ? realloc(l->s, (size_t)nc * sizeof *ns) : NULL;
        if (!ns) goto oom;
        l->s = ns;
        l->scap = nc;
    }
    rule_meta *m = &l->m[l->nr];
    memset(m, 0, sizeof *m);
    memcpy(m->oid, oid, 12);
    memcpy(m->name, name.p, name.n);
    m->mode = (uint8_t)md;
    {   /* D62 */
        int em; size_t tn;
        rules_email_from_bson(doc, len, &em, m->to, &tn);
        m->email = em ? 1 : 0; m->to_n = (uint8_t)tn;
    }
    m->nsrc = (uint16_t)nsrc;
    m->src_off = (uint32_t)l->ns;
    memcpy(l->s[l->ns], src, (size_t)nsrc * 12);
    l->ns += nsrc;
    for (int i = 0; i < nt; i++) {
        l->r[l->n] = ar[i];
        l->t[l->n++] = (rule_term){ l->nr, (uint8_t)(i >= np) };
    }
    l->nr++;
    return 0;
oom:
    while (nt--) ac_rule_free(&ar[nt]);
    l->err = -ENOMEM;
    return 1;
}

int rules_rebuild(mongo_conn *c) {
    load_ctx l = { 0 };
    bson_t f;
    bson_init(&f);
    bson_append_bool(&f, "enabled", 1);
    int rc = bson_finish(&f);
    pthread_mutex_lock(&g_build);   /* the DB read happens under the lock: a later writer always sees the earlier write */
    if (rc == 0) rc = mongo_find(c, "rules", &f, NULL, 0, load_cb, &l);
    bson_free(&f);
    ac_automaton *ac = NULL;
    if (rc == 0 && l.err) rc = l.err;
    if (rc == 0) rc = ac_build(l.r, l.n, &ac);
    for (int i = 0; i < l.n; i++) ac_rule_free(&l.r[i]);
    free(l.r);
    if (rc == 0) rc = rules_publish(ac, l.m, l.nr, l.t, l.n, l.s);
    if (rc != 0) { ac_free(ac); free(l.m); free(l.t); free(l.s); }
    pthread_mutex_unlock(&g_build);
    if (rc != 0) siem_log("rules rebuild failed: %s", strerror(-rc));
    else siem_log("rules snapshot: %d basic/simple/hex rule(s), %d term(s)", l.nr, l.n);
    return rc;
}

/* ------------------------------------------------------------------ D49 sources */

static int oid_cmp(const void *a, const void *b) { return memcmp(a, b, 12); }

/* Sorts out[0..n) and drops duplicates. Count, or -EINVAL if none are left. */
static int src_norm(uint8_t (*out)[12], int n) {
    if (n < 1) return -EINVAL;
    qsort(out, (size_t)n, 12, oid_cmp);
    int k = 1;
    for (int i = 1; i < n; i++) if (memcmp(out[i], out[k - 1], 12)) memcpy(out[k++], out[i], 12);
    return k;
}

#define RULE_NAME_MAX_B 128
#define RULE_PATTERN_MAX_B 4096
static int has_nul(str_t s) { return s.n && memchr(s.p, 0, s.n) != NULL; }

int rules_def_parse(const json_val *root, rule_def *r, char *err, size_t errn) {
    int have_name = 0, have_mode = 0, have_pat = 0, have_terms = 0;
    memset(r, 0, offsetof(rule_def, src));
    r->enabled = 1;
    snprintf(err, errn, "invalid rule definition");
    if (json_typeof(root) != JSON_OBJ) return -EINVAL;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "name")) { if (json_get_str(m, &r->name) != 0) return -EINVAL; have_name = 1; }
        else if (str_eq(k, "mode")) { if (json_get_str(m, &r->mode) != 0) return -EINVAL; have_mode = 1; }
        else if (str_eq(k, "pattern")) { if (json_get_str(m, &r->pat) != 0) return -EINVAL; have_pat = 1; }
        else if (str_eq(k, "sources")) { if ((r->nsrc = rules_sources_from_json(m, r->src)) < 0) return -EINVAL; }   /* D49; "categories" → bad */
        else if (str_eq(k, "enabled")) { if (json_get_bool(m, &r->enabled) != 0) return -EINVAL; }
        else if (str_eq(k, "email_on_alert")) { if (json_get_bool(m, &r->email) != 0) return -EINVAL; r->have_email = 1; }   /* D62 */
        else if (str_eq(k, "email_to")) {
            if (json_get_str(m, &r->email_to) != 0 || !rules_email_ok(r->email_to)) { snprintf(err, errn, "invalid email_to"); return -EINVAL; }
            r->have_to = 1;
        }
        else if (str_eq(k, "present") || str_eq(k, "absent")) {
            int w = k.p[0] == 'a';
            size_t len = json_arr_len(m);
            if (json_typeof(m) != JSON_ARR) return -EINVAL;
            if (len > RULE_TERMS_MAX) {
                snprintf(err, errn, "%s: at most %d terms", w ? "absent" : "present", RULE_TERMS_MAX);
                return -EINVAL;
            }
            for (size_t j = 0; j < len; j++) if (json_get_str(json_arr_at(m, j), &r->terms[w][j]) != 0) return -EINVAL;
            r->nterm[w] = (int)len;
            have_terms = 1;
        }
        else return -EINVAL;
    }
    str_t mode = r->mode, pat = r->pat;
    int basic = r->basic = str_eq(mode, "basic");   /* D36: basic has present/absent and no pattern; the legacy modes the reverse */
    if (!have_name || !have_mode || r->nsrc < 1 || r->name.n < 1 || r->name.n > RULE_NAME_MAX_B || has_nul(r->name) ||
        !(basic || str_eq(mode, "simple") || str_eq(mode, "hex") || str_eq(mode, "nosql")) ||
        (basic ? have_pat : (have_terms || !have_pat || pat.n < 1 || pat.n > RULE_PATTERN_MAX_B || has_nul(pat))))
        return -EINVAL;
    if (basic) return rules_terms_check(r->terms[0], r->nterm[0], r->terms[1], r->nterm[1], err, errn);
    if (!str_eq(mode, "nosql")) {
        ac_rule ar;
        if (rules_compile(str_eq(mode, "hex"), pat.p, pat.n, &ar, err, errn) != 0) return -EINVAL;
        ac_rule_free(&ar);
        return 0;
    }
    bson_t f;
    if (nosql_filter_build(pat.p, pat.n, &f, err, errn) != 0) return -EINVAL;
    bson_free(&f);
    return 0;
}

int rules_sources_from_json(const json_val *a, uint8_t out[RULE_SOURCES_MAX][12]) {
    if (!a || json_typeof(a) != JSON_ARR) return -EINVAL;
    size_t n = json_arr_len(a);
    if (n < 1 || n > RULE_SOURCES_MAX) return -EINVAL;
    for (size_t i = 0; i < n; i++) {
        str_t s;
        if (json_get_str(json_arr_at(a, i), &s) != 0 || bson_oid_from_hex(s.p, s.n, out[i]) != 0) return -EINVAL;
    }
    return src_norm(out, (int)n);
}

int rules_sources_from_bson(const uint8_t *arr, size_t n, uint8_t out[RULE_SOURCES_MAX][12]) {
    bson_iter it;
    int k = 0, r;
    const uint8_t *o;
    if (!arr || bson_iter_init(&it, arr, n) != 0) return -EINVAL;
    while ((r = bson_iter_next(&it)) > 0) {
        if (k == RULE_SOURCES_MAX || bson_iter_oid(&it, &o) != 0) return -EINVAL;
        memcpy(out[k++], o, 12);
    }
    return r < 0 ? -EINVAL : src_norm(out, k);
}

static int count_cb(const uint8_t *doc, size_t len, void *ud) { (void)doc; (void)len; (*(int *)ud)++; return 0; }

int rules_sources_exist(mongo_conn *c, const uint8_t src[][12], int n) {
    if (!c || n < 1 || n > RULE_SOURCES_MAX) return -EINVAL;
    bson_t f, proj;
    bson_init(&f);
    bson_append_doc_begin(&f, "_id");
    rules_sources_append(&f, "$in", src, n);
    bson_append_doc_end(&f);
    bson_init(&proj);
    bson_append_int32(&proj, "_id", 1);
    int found = 0, rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&proj);
    if (rc == 0) rc = mongo_find_ex(c, "webhooks", &f, NULL, &proj, n, 5000, count_cb, &found);
    bson_free(&f);
    bson_free(&proj);
    return rc != 0 ? rc : found == n ? 0 : -ENOENT;   /* src is duplicate-free, _id unique */
}

void rules_sources_append(bson_t *d, const char *key, const uint8_t src[][12], int n) {
    bson_append_array_begin(d, key);
    for (int i = 0; i < n; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_oid(d, k, src[i]); }
    bson_append_array_end(d);
}

int rules_sources_json(buf_t *b, const uint8_t *arr, size_t n) {
    bson_iter it;
    const uint8_t *o;
    int rc = buf_append_byte(b, '['), first = 1;
    if (rc == 0 && arr && bson_iter_init(&it, arr, n) == 0)
        while (rc == 0 && bson_iter_next(&it) > 0) {
            char hex[25];
            if (bson_iter_oid(&it, &o) != 0) continue;
            bson_oid_to_hex(o, hex);
            if (!first) rc = buf_append_byte(b, ',');
            first = 0;
            if (rc == 0) rc = buf_append_byte(b, '"');
            if (rc == 0) rc = buf_append(b, hex, 24);
            if (rc == 0) rc = buf_append_byte(b, '"');
        }
    if (rc == 0) rc = buf_append_byte(b, ']');
    return rc;
}

int rules_drop_source(mongo_conn *c, const uint8_t oid[12]) {
    if (!c) return -EINVAL;
    bson_t cmd;   /* ordered: $pull everywhere, then disable whatever was left without a source */
    bson_init(&cmd);
    bson_append_cstr(&cmd, "update", "rules");
    bson_append_array_begin(&cmd, "updates");
      bson_append_doc_begin(&cmd, "0");
        bson_append_doc_begin(&cmd, "q"); bson_append_oid(&cmd, "sources", oid); bson_append_doc_end(&cmd);
        bson_append_doc_begin(&cmd, "u");
          bson_append_doc_begin(&cmd, "$pull"); bson_append_oid(&cmd, "sources", oid); bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_bool(&cmd, "multi", 1);
      bson_append_doc_end(&cmd);
      bson_append_doc_begin(&cmd, "1");
        bson_append_doc_begin(&cmd, "q");
          bson_append_doc_begin(&cmd, "sources"); bson_append_int32(&cmd, "$size", 0); bson_append_doc_end(&cmd);
          bson_append_bool(&cmd, "enabled", 1);
        bson_append_doc_end(&cmd);
        bson_append_doc_begin(&cmd, "u");
          bson_append_doc_begin(&cmd, "$set"); bson_append_bool(&cmd, "enabled", 0); bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_bool(&cmd, "multi", 1);
      bson_append_doc_end(&cmd);
    bson_append_array_end(&cmd);
    bson_append_bool(&cmd, "ordered", 1);
    buf_t reply = { 0 };
    int rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(c, &cmd, &reply);
    bson_free(&cmd);
    buf_free(&reply);
    if (rc == 0) (void)meta_gen_bump(c, "rules");   /* D34; logs its own failure */
    else siem_log("rules: drop source failed: %s (%s)", strerror(-rc), mongo_last_error(c));
    return rc;
}

int rules_migrate_select(unsigned rule_cats, const unsigned *hook_bits, int nhooks, int *out) {
    int n = 0;
    for (int i = 0; i < nhooks; i++) if (!rule_cats || (hook_bits[i] & rule_cats)) out[n++] = i;
    return n;
}

#define MIGRATE_MAX 100000   /* rules / webhooks read by the migration; more is refused, not truncated */
typedef struct { uint8_t oid[12]; unsigned bits; } mig_item;
typedef struct { mig_item *v; int n, cap, err, arr; const char *field; } mig_vec;

/* {_id, <field>} → (oid, category bits); field "category" (webhook: one string) or "categories" (rule: array). */
static int mig_cb(const uint8_t *doc, size_t len, void *ud) {
    mig_vec *m = ud;
    bson_iter it, sub;
    const uint8_t *oid, *a;
    size_t an;
    str_t s;
    if (bson_find(doc, len, "_id", &it) != 1 || bson_iter_oid(&it, &oid) != 0) return 0;
    if (m->n == m->cap) {
        mig_item *nv = m->cap < MIGRATE_MAX ? realloc(m->v, (size_t)(m->cap ? m->cap * 2 : 64) * sizeof *nv) : NULL;
        if (!nv) { m->err = m->cap < MIGRATE_MAX ? -ENOMEM : -E2BIG; return 1; }
        m->v = nv; m->cap = m->cap ? m->cap * 2 : 64;
    }
    mig_item *x = &m->v[m->n++];
    memcpy(x->oid, oid, 12);
    x->bits = 0;   /* unknown names add nothing: the old scope ignored them too */
    if (bson_find(doc, len, m->field, &it) != 1) return 0;
    if (!m->arr) { if (bson_iter_utf8(&it, &s) == 0) x->bits = rules_cat_bit(s.p, s.n); return 0; }
    if (bson_iter_doc(&it, &a, &an) == 0 && bson_iter_init(&sub, a, an) == 0)
        while (bson_iter_next(&sub) > 0) if (bson_iter_utf8(&sub, &s) == 0) x->bits |= rules_cat_bit(s.p, s.n);
    return 0;
}

static int mig_find(mongo_conn *c, const char *coll, const char *field, int pending_only, mig_vec *m) {
    bson_t f, p;
    bson_init(&f);
    if (pending_only) { bson_append_doc_begin(&f, "sources"); bson_append_bool(&f, "$exists", 0); bson_append_doc_end(&f); }
    bson_init(&p);
    bson_append_int32(&p, field, 1);
    m->field = field;
    m->arr = pending_only;   /* rules carry a categories array, webhooks one category string */
    int rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&p);
    if (rc == 0) rc = mongo_find_ex(c, coll, &f, NULL, &p, 0, 0, mig_cb, m);
    if (rc == 0) rc = m->err;
    bson_free(&f);
    bson_free(&p);
    return rc;
}

static int none_cb(const uint8_t *doc, size_t len, void *ud) { (void)doc; (void)len; (void)ud; return 0; }

/* Copies every unmigrated rule unchanged into backup (same _id; a copy already there is kept, so reruns are safe). */
static int mig_backup(mongo_conn *c, const char *rules_coll, const char *backup) {
    bson_t p;
    bson_init(&p);
    bson_append_doc_begin(&p, "0");
      bson_append_doc_begin(&p, "$match");
        bson_append_doc_begin(&p, "sources"); bson_append_bool(&p, "$exists", 0); bson_append_doc_end(&p);
      bson_append_doc_end(&p);
    bson_append_doc_end(&p);
    bson_append_doc_begin(&p, "1");
      bson_append_doc_begin(&p, "$merge");
        bson_append_cstr(&p, "into", backup);
        bson_append_cstr(&p, "whenMatched", "keepExisting");
        bson_append_cstr(&p, "whenNotMatched", "insert");
      bson_append_doc_end(&p);
    bson_append_doc_end(&p);
    int rc = bson_finish(&p);
    if (rc == 0) rc = mongo_aggregate(c, rules_coll, &p, 0, none_cb, NULL);
    bson_free(&p);
    return rc;
}

int rules_migrate_sources(void) {
    mongo_conn *c = dbpool_get(5000);
    if (!c) { siem_log("rules: sources migration skipped: no db connection"); return -EAGAIN; }
    int rc = rules_migrate_sources_in(c, "rules", "webhooks", "rules_m8_backup");
    dbpool_put(c, !mongo_is_open(c));
    return rc;
}

int rules_migrate_sources_in(mongo_conn *c, const char *rules_coll, const char *hooks_coll, const char *backup) {
    if (!c || !rules_coll || !hooks_coll || !backup) return -EINVAL;
    mig_vec hooks = { 0 }, rules = { 0 };
    int rc = mig_find(c, rules_coll, "categories", 1, &rules), done = 0, off = 0, capped = 0;
    if (rc == 0 && rules.n && (rc = mig_backup(c, rules_coll, backup)) != 0)   /* after the find: covers every rule found */
        siem_log("rules: sources migration: backup to %s failed, no rule rewritten: %s (%s)", backup, strerror(-rc),
                 mongo_last_error(c));
    else if (rc == 0 && rules.n) rc = mig_find(c, hooks_coll, "category", 0, &hooks);
    int nh = hooks.n ? hooks.n : 1;
    unsigned *bits = rc == 0 && rules.n ? malloc((size_t)nh * sizeof *bits) : NULL;
    int *sel = bits ? malloc((size_t)nh * sizeof *sel) : NULL;
    if (rc == 0 && rules.n && !sel) rc = -ENOMEM;
    for (int i = 0; rc == 0 && i < hooks.n; i++) bits[i] = hooks.v[i].bits;
    for (int i = 0; rc == 0 && i < rules.n; i++) {
        int ns = rules_migrate_select(rules.v[i].bits, bits, hooks.n, sel);
        if (ns > RULE_SOURCES_MAX) { ns = RULE_SOURCES_MAX; capped++; }
        bson_t f, u;
        bson_init(&f);
        bson_append_oid(&f, "_id", rules.v[i].oid);
        bson_append_doc_begin(&f, "sources"); bson_append_bool(&f, "$exists", 0); bson_append_doc_end(&f);   /* idempotent */
        bson_init(&u);
        bson_append_doc_begin(&u, "$set");
        bson_append_array_begin(&u, "sources");
        for (int k = 0; k < ns; k++) { char key[12]; snprintf(key, sizeof key, "%d", k); bson_append_oid(&u, key, hooks.v[sel[k]].oid); }
        bson_append_array_end(&u);
        if (ns == 0) bson_append_bool(&u, "enabled", 0);
        bson_append_doc_end(&u);
        bson_append_doc_begin(&u, "$unset"); bson_append_cstr(&u, "categories", ""); bson_append_doc_end(&u);
        rc = bson_finish(&f);
        if (rc == 0) rc = bson_finish(&u);
        if (rc == 0) rc = mongo_update_one(c, rules_coll, &f, &u);
        bson_free(&f);
        bson_free(&u);
        if (rc == -ENOENT) rc = 0;   /* migrated meanwhile */
        else if (rc == 0) { done++; off += ns == 0; }
    }
    if (done) (void)meta_gen_bump(c, "rules");
    if (rc != 0) siem_log("rules: sources migration failed after %d rule(s): %s (%s)", done, strerror(-rc), mongo_last_error(c));
    else if (rules.n) siem_log("rules: migrated %d rule(s) to sources; %d disabled (no webhooks), %d capped at %d sources",
                               done, off, capped, RULE_SOURCES_MAX);
    free(sel); free(bits); free(hooks.v); free(rules.v);
    return rc;
}
