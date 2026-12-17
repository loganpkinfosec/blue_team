/* sweep.c — NoSQL rule sweep thread (D15b). OWNER: crew-3.
 * Every interval: for each enabled mode:"nosql" rule, find events with received_at in (checkpoint, now-2s],
 * write one alert per match, then persist the checkpoint. A db error keeps the old checkpoint, so the next
 * tick retries the same window (alerts already written for it are duplicated; accepted). */
#include "dbpool.h"
#include "net.h"
#include "nosql.h"
#include "rules.h"
#include <pthread.h>
#include <stdio.h>
#include <time.h>

#define PER_RULE_CAP 10000   /* alerts per rule per tick */
#define MAX_RULES    1024
#define LAG_MS       2000
#define QUERY_MS     5000

typedef struct { uint8_t oid[12]; char name[129]; char cats[5][24]; int ncats; bson_t f; } arule;
typedef struct { uint8_t oid[12]; int alert; } whook;
typedef struct { uint8_t e[12], w[12]; char cat[24]; } hit;
typedef struct { void *p; int n, cap, err, full; } vec;

static pthread_t g_thr;
static int g_on, g_stop, g_interval;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Returns a slot for one more element of size sz, or NULL (v->err set). */
static void *vec_add(vec *v, size_t sz) {
    if (v->n == v->cap) {
        int nc = v->cap ? v->cap * 2 : 16;
        void *p = realloc(v->p, (size_t)nc * sz);
        if (!p) { v->err = 1; return NULL; }
        v->p = p; v->cap = nc;
    }
    return (char *)v->p + (size_t)v->n++ * sz;
}

static int cp_cb(const uint8_t *d, size_t l, void *ud) {
    bson_iter it;
    if (bson_find(d, l, "checkpoint", &it) == 1) (void)bson_iter_datetime(&it, ud);
    return 1;
}

static int rule_cb(const uint8_t *d, size_t l, void *ud) {
    vec *v = ud;
    bson_iter it, sub;
    const uint8_t *oid, *cd;
    size_t cl;
    str_t name, pat;
    if (v->n >= MAX_RULES) { v->full = 1; return 1; }
    if (bson_find(d, l, "_id", &it) != 1 || bson_iter_oid(&it, &oid) != 0) return 0;
    if (bson_find(d, l, "name", &it) != 1 || bson_iter_utf8(&it, &name) != 0) return 0;
    if (bson_find(d, l, "pattern", &it) != 1 || bson_iter_utf8(&it, &pat) != 0) return 0;
    arule *r = vec_add(v, sizeof *r);
    if (!r) return 1;
    memset(r, 0, sizeof *r);
    memcpy(r->oid, oid, 12);
    snprintf(r->name, sizeof r->name, "%.*s", (int)(name.n < 128 ? name.n : 128), name.p);
    char err[160];
    if (nosql_filter_build(pat.p, pat.n, &r->f, err, sizeof err) != 0) {
        siem_log("sweep: skipping rule '%s': %s", r->name, err);
        v->n--;
        return 0;
    }
    if (bson_find(d, l, "categories", &it) == 1 && bson_iter_doc(&it, &cd, &cl) == 0 && bson_iter_init(&sub, cd, cl) == 0)
        while (bson_iter_next(&sub) == 1 && r->ncats < 5) {
            str_t s;
            if (bson_iter_utf8(&sub, &s) == 0 && s.n < sizeof r->cats[0] && rules_cat_bit(s.p, s.n))
                { memcpy(r->cats[r->ncats], s.p, s.n); r->ncats++; }
        }
    return 0;
}

static int hook_cb(const uint8_t *d, size_t l, void *ud) {
    vec *v = ud;
    bson_iter it;
    const uint8_t *oid;
    if (bson_find(d, l, "_id", &it) != 1 || bson_iter_oid(&it, &oid) != 0) return 0;
    whook *w = vec_add(v, sizeof *w);
    if (!w) return 1;
    memcpy(w->oid, oid, 12);
    w->alert = 0;
    if (bson_find(d, l, "alert_on_hit", &it) == 1) (void)bson_iter_bool(&it, &w->alert);
    return 0;
}

static int hit_cb(const uint8_t *d, size_t l, void *ud) {
    vec *v = ud;
    bson_iter it;
    const uint8_t *eo, *wo;
    str_t cat;
    if (bson_find(d, l, "_id", &it) != 1 || bson_iter_oid(&it, &eo) != 0) return 0;
    hit *h = vec_add(v, sizeof *h);
    if (!h) return 1;
    memcpy(h->e, eo, 12);
    memset(h->w, 0, 12);
    h->cat[0] = 0;
    if (bson_find(d, l, "webhook_id", &it) == 1 && bson_iter_oid(&it, &wo) == 0) memcpy(h->w, wo, 12);
    if (bson_find(d, l, "category", &it) == 1 && bson_iter_utf8(&it, &cat) == 0)
        snprintf(h->cat, sizeof h->cat, "%.*s", (int)(cat.n < 23 ? cat.n : 23), cat.p);
    if (v->n >= PER_RULE_CAP) { v->full = 1; return 1; }
    return 0;
}

/* {$and:[{received_at:{$gt:lo,$lte:hi}}, rule filter, optional {category:{$in:[...]}}]} */
static int build_filter(bson_t *f, const arule *r, int64_t lo, int64_t hi) {
    bson_init(f);
    bson_append_array_begin(f, "$and");
    bson_append_doc_begin(f, "0");
    bson_append_doc_begin(f, "received_at");
    bson_append_datetime(f, "$gt", lo);
    bson_append_datetime(f, "$lte", hi);
    bson_append_doc_end(f);
    bson_append_doc_end(f);
    bson_append_raw_doc(f, "1", 3, bson_data(&r->f), bson_len(&r->f));
    if (r->ncats) {
        bson_append_doc_begin(f, "2");
        bson_append_doc_begin(f, "category");
        bson_append_array_begin(f, "$in");
        for (int i = 0; i < r->ncats; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_cstr(f, k, r->cats[i]); }
        bson_append_array_end(f);
        bson_append_doc_end(f);
        bson_append_doc_end(f);
    }
    bson_append_array_end(f);
    return bson_finish(f);
}

static int write_alert(mongo_conn *c, const arule *r, const hit *h, int notify, int64_t at) {
    uint8_t aoid[12];
    bson_t d;
    bson_init(&d);
    if (bson_oid_generate(aoid) == 0) bson_append_oid(&d, "_id", aoid);
    bson_append_oid(&d, "rule_id", r->oid);
    bson_append_cstr(&d, "rule_name", r->name);
    bson_append_cstr(&d, "mode", "nosql");
    bson_append_oid(&d, "event_id", h->e);
    bson_append_oid(&d, "webhook_id", h->w);
    bson_append_cstr(&d, "category", h->cat);
    bson_append_datetime(&d, "matched_at", at);
    bson_append_bool(&d, "notify", notify);
    int rc = bson_finish(&d);
    if (rc == 0) rc = mongo_insert_one(c, "alerts", &d);
    bson_free(&d);
    return rc;
}

static int save_checkpoint(mongo_conn *c, int64_t cp) {
    bson_t f, u;
    bson_init(&f); bson_append_cstr(&f, "_id", "nosql");
    bson_init(&u); bson_append_doc_begin(&u, "$set"); bson_append_datetime(&u, "checkpoint", cp); bson_append_doc_end(&u);
    int rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&u);
    if (rc == 0) rc = mongo_update_one(c, "sweep_state", &f, &u);
    if (rc == -ENOENT) {
        bson_t d;
        bson_init(&d); bson_append_cstr(&d, "_id", "nosql"); bson_append_datetime(&d, "checkpoint", cp);
        rc = bson_finish(&d);
        if (rc == 0) rc = mongo_insert_one(c, "sweep_state", &d);
        bson_free(&d);
    }
    bson_free(&f); bson_free(&u);
    return rc;
}

static int tick(int interval_s) {
    mongo_conn *c = dbpool_get(2000);
    if (!c) return -EAGAIN;
    vec rules = { 0 }, hooks = { 0 };
    bson_t q, proj;
    int64_t cp = -1, hi = now_ms() - LAG_MS, lo;
    int rc;
    bson_init(&q);
    bson_append_cstr(&q, "_id", "nosql");
    rc = bson_finish(&q);
    if (rc == 0) rc = mongo_find_ex(c, "sweep_state", &q, NULL, NULL, 1, QUERY_MS, cp_cb, &cp);
    lo = cp >= 0 ? cp : hi + LAG_MS - (int64_t)interval_s * 1000;   /* first run: do not sweep all history */
    bson_free(&q);
    if (rc == 0 && lo < hi) {
        bson_init(&q);
        bson_append_cstr(&q, "mode", "nosql");
        bson_append_bool(&q, "enabled", 1);
        rc = bson_finish(&q);
        if (rc == 0) rc = mongo_find_ex(c, "rules", &q, NULL, NULL, 0, QUERY_MS, rule_cb, &rules);
        if (rc == 0 && rules.err) rc = -ENOMEM;
        bson_free(&q);
        if (rules.full) siem_log("sweep: more than %d nosql rules; extras ignored", MAX_RULES);
        if (rc == 0 && rules.n) {
            bson_init(&proj);
            bson_append_int32(&proj, "alert_on_hit", 1);
            rc = bson_finish(&proj);
            if (rc == 0) rc = mongo_find_ex(c, "webhooks", NULL, NULL, &proj, 0, QUERY_MS, hook_cb, &hooks);
            if (rc == 0 && hooks.err) rc = -ENOMEM;
            bson_free(&proj);
        }
        bson_init(&proj);
        bson_append_int32(&proj, "webhook_id", 1);
        bson_append_int32(&proj, "category", 1);
        if (rc == 0) rc = bson_finish(&proj);
        arule *ar = rules.p;
        int adv_rule = rules.n;
        for (int r = 0; rc == 0 && r < adv_rule; r++) {
            vec hits = { 0 };
            bson_t f;
            rc = build_filter(&f, &ar[r], lo, hi);
            if (rc == 0) rc = mongo_find_ex(c, "events", &f, NULL, &proj, PER_RULE_CAP + 1, QUERY_MS, hit_cb, &hits);
            bson_free(&f);
            if (rc == 0 && hits.err) rc = -ENOMEM;
            if (hits.full) siem_log("sweep: rule '%s' hit the %d alert cap this tick", ar[r].name, PER_RULE_CAP);
            hit *h = hits.p;
            for (int i = 0; rc == 0 && i < hits.n; i++) {
                int notify = 0;
                whook *w = hooks.p;
                for (int j = 0; j < hooks.n; j++) if (!memcmp(w[j].oid, h[i].w, 12)) { notify = w[j].alert; break; }
                rc = write_alert(c, &ar[r], &h[i], notify, now_ms());
            }
            free(hits.p);
        }
        for (int r = 0; r < adv_rule; r++) bson_free(&ar[r].f);
        bson_free(&proj);
    }
    if (rc == 0 && lo < hi) rc = save_checkpoint(c, hi);
    if (rc != 0) siem_log("sweep: tick failed, will retry: %s (%s)", strerror(-rc), mongo_last_error(c));
    free(rules.p); free(hooks.p);
    dbpool_put(c, !mongo_is_open(c));
    return rc;
}

static void *loop(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    while (!g_stop) {
        struct timespec dl;
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += g_interval;
        while (!g_stop && pthread_cond_timedwait(&g_cv, &g_mu, &dl) != ETIMEDOUT) {}
        if (g_stop) break;
        pthread_mutex_unlock(&g_mu);
        if (tick(g_interval) == -EAGAIN) siem_log("sweep: no db connection, will retry");
        pthread_mutex_lock(&g_mu);
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

int sweep_start(int interval_s) {
    if (interval_s <= 0) return 0;
    if (g_on) return -EALREADY;
    pthread_condattr_t ca;
    if (pthread_condattr_init(&ca) != 0) return -ENOMEM;
    int rc = pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(&g_cv, &ca);
    pthread_condattr_destroy(&ca);
    if (rc != 0) return -rc;
    g_stop = 0; g_interval = interval_s;
    if ((rc = pthread_create(&g_thr, NULL, loop, NULL)) != 0) { pthread_cond_destroy(&g_cv); return -rc; }
    g_on = 1;
    siem_log("sweep: every %d s", interval_s);
    return 0;
}

void sweep_stop(void) {
    if (!g_on) return;
    pthread_mutex_lock(&g_mu);
    g_stop = 1;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(g_thr, NULL);
    pthread_cond_destroy(&g_cv);
    g_on = 0;
}
