/* rules.c — rules snapshot: build once per rule change, scans hold a refcounted pointer and never lock. OWNER: crew-1.
 * acquire/publish share one mutex so a reader can never ref a snapshot that is being freed; readers re-acquire
 * only when rules_gen() moves, so the hot path stays lock-free. */
#include "rules.h"
#include "bson.h"
#include "net.h"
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

static void snap_free(rules_snap *s) { ac_free(s->ac); free(s->meta); free(s); }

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

int rules_publish(ac_automaton *ac, rule_meta *meta, int n) {
    rules_snap *s = calloc(1, sizeof *s);
    if (!s) return -ENOMEM;
    atomic_init(&s->ref, 1);   /* the reference g_cur owns */
    s->ac = ac; s->meta = meta; s->n = n;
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

typedef struct { ac_rule *r; rule_meta *m; int n, cap, err; } load_ctx;

static int load_cb(const uint8_t *doc, size_t len, void *ud) {
    load_ctx *l = ud;
    bson_iter it;
    str_t name = { "", 0 }, mode = { "", 0 }, pat = { "", 0 };
    const uint8_t *oid = NULL, *cats = NULL;
    size_t catn = 0;
    if (bson_iter_init(&it, doc, len) != 0) return 0;
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "pattern")) (void)bson_iter_utf8(&it, &pat);
        else if (!strcmp(it.key, "categories")) (void)bson_iter_doc(&it, &cats, &catn);
    }
    int is_hex = str_eq(mode, "hex");
    if (r < 0 || !oid || !(is_hex || str_eq(mode, "simple"))) return 0;   /* nosql rules belong to the sweep thread */
    char hex[25], err[96];
    bson_oid_to_hex(oid, hex);
    ac_rule ar;
    if (name.n > 128 || rules_compile(is_hex, pat.p, pat.n, &ar, err, sizeof err) != 0) {
        siem_log("rules: skipping rule %s: %s", hex, name.n > 128 ? "bad name" : err);
        return 0;
    }
    if (l->n == l->cap) {
        int nc = l->cap ? l->cap * 2 : 64;
        ac_rule *nr = realloc(l->r, (size_t)nc * sizeof *nr);
        if (nr) l->r = nr;
        rule_meta *nm = nr ? realloc(l->m, (size_t)nc * sizeof *nm) : NULL;
        if (nm) l->m = nm;
        if (!nr || !nm) { ac_rule_free(&ar); l->err = -ENOMEM; return 1; }
        l->cap = nc;
    }
    rule_meta *m = &l->m[l->n];
    memset(m, 0, sizeof *m);
    memcpy(m->oid, oid, 12);
    memcpy(m->name, name.p, name.n);
    m->hex = (uint8_t)is_hex;
    if (cats) {
        bson_iter ci;
        if (bson_iter_init(&ci, cats, catn) == 0)
            while (bson_iter_next(&ci) > 0) { str_t c; if (bson_iter_utf8(&ci, &c) == 0) m->cats |= rules_cat_bit(c.p, c.n); }
    }
    l->r[l->n++] = ar;
    return 0;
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
    if (rc == 0) rc = rules_publish(ac, l.m, l.n);
    if (rc != 0) { ac_free(ac); free(l.m); }
    pthread_mutex_unlock(&g_build);
    if (rc != 0) siem_log("rules rebuild failed: %s", strerror(-rc));
    else siem_log("rules snapshot: %d simple/hex rule(s)", l.n);
    return rc;
}
