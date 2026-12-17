/* hook.c — /hook/<token> ingest (moved from api.c, D35) + D34 meta-gen signal. OWNER: crew-2.
 * The handler gets its worker's Mongo connection in req->db (may be NULL → 503). No mongo_* call inside a find callback. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdatomic.h>
#include <pthread.h>
#include "hook.h"
#include "bson.h"
#include "dbpool.h"
#include "http.h"
#include "json.h"
#include "jsonbson.h"
#include "net.h"
#include "rules.h"
#include "scan.h"
#include "token.h"
#include <stdio.h>
#include <time.h>

/* D9b: token-cache epoch. In the collector it mirrors meta gen.webhooks (D34), stored by the poll thread. */
static _Atomic uint64_t webhook_epoch;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Strict UTF-8 (no overlongs, no surrogates, <= U+10FFFF). Shared with ws.c (D42). */
int utf8_valid(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c < 0x80) { i++; continue; }
        size_t len; uint32_t cp;
        if (c >= 0xC2 && c <= 0xDF) { len = 2; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; cp = c & 0x07; }
        else return 0;
        if (n - i < len) return 0;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if ((len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
            return 0;
        i += len;
    }
    return 1;
}

static int has_nul(str_t s) { return s.n && memchr(s.p, 0, s.n) != NULL; }

/* Same response helpers as api.c (kept static there). */
static int not_found(http_resp *resp) { return resp_error(resp, 404, "not_found", "not found"); }
static int db_down(http_resp *resp) { return resp_error(resp, 503, "db_unavailable", "database unavailable"); }
/* Returns 1 when the connection is usable (reconnecting once if it was closed); else fills a 503. */
static int db_ready(const http_req *req, http_resp *resp) {
    mongo_conn *c = req->db;
    if (!c) { db_down(resp); return 0; }
    if (!mongo_is_open(c)) {
        int rc = mongo_reconnect(c);
        if (rc != 0) { siem_log("mongo_reconnect failed: %s", strerror(-rc)); db_down(resp); return 0; }
    }
    return 1;
}

/* Maps a failed mongo_* return to a response. */
static int db_fail(mongo_conn *db, http_resp *resp, int rc) {
    if (rc == -EPIPE || rc == -ECONNRESET || rc == -ETIMEDOUT || rc == -EPROTO || rc == -ECONNREFUSED || !db || !mongo_is_open(db))
        return db_down(resp);
    return resp_error(resp, 500, "internal", "internal error");
}
static int db_error(const http_req *req, http_resp *resp, const char *op, int rc) {
    siem_log("mongo %s failed: %s (%s)", op, strerror(-rc), mongo_last_error(req->db));
    return db_fail(req->db, resp, rc);
}

/* ------------------------------------------------------------------ ingest */

static int wh_lookup_cb(const uint8_t *doc, size_t len, void *ud) {
    hook_wh *w = ud;
    bson_iter it;
    if (bson_iter_init(&it, doc, len) != 0) return 1;
    int r;
    int have_oid = 0;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) {
            const uint8_t *o;
            if (bson_iter_oid(&it, &o) == 0) { memcpy(w->oid, o, 12); have_oid = 1; }
        } else if (!strcmp(it.key, "alert_on_hit")) (void)bson_iter_bool(&it, &w->alert);
        else if (!strcmp(it.key, "transport")) {   /* D45: missing or unknown = "post" */
            str_t ts;
            w->ws = bson_iter_utf8(&it, &ts) == 0 && ts.n == 9 && !memcmp(ts.p, "websocket", 9);
        } else if (!strcmp(it.key, "category")) {
            str_t cs;
            if (bson_iter_utf8(&it, &cs) == 0 && cs.n < sizeof w->cat) { memcpy(w->cat, cs.p, cs.n); w->cat_n = cs.n; }
        }
    }
    if (r == 0) rules_email_from_bson(doc, len, &w->email, w->to, &w->to_n);   /* D62 */
    if (r == 0 && have_oid) w->found = 1;
    return 1;
}

static int is_json_ct(str_t ct) {
    /* "application/json[;...]" or "<type>/<x>+json[;...]", case-insensitive. */
    size_t n = 0;
    while (n < ct.n && ct.p[n] != ';' && ct.p[n] != ' ') n++;
    static const char aj[] = "application/json";
    if (n == sizeof aj - 1 && strncasecmp(ct.p, aj, n) == 0) return 1;
    return n > 5 && strncasecmp(ct.p + n - 5, "+json", 5) == 0;
}

/* Builds the event document. with_body: try to include the parsed JSON copy. */
static int build_event(bson_t *d, const http_req *req, const uint8_t woid[12], const uint8_t eoid[12],
                       const char *token, const char *category, size_t cat_n, int64_t ts, const json_val *body_root,
                       const char *body_error) {
    bson_init(d);
    bson_append_oid(d, "_id", eoid);
    bson_append_oid(d, "webhook_id", woid);
    bson_append_cstr(d, "token", token);
    bson_append_utf8(d, "category", category, cat_n);
    bson_append_datetime(d, "received_at", ts);
    bson_append_cstr(d, "src_ip", req->peer_ip);
    if (req->content_type.n && utf8_valid((const uint8_t *)req->content_type.p, req->content_type.n) && !has_nul(req->content_type))
        bson_append_utf8(d, "content_type", req->content_type.p, req->content_type.n);
    else bson_append_cstr(d, "content_type", "");
    bson_append_int64(d, "size", (int64_t)req->body_len);
    if (utf8_valid(req->body, req->body_len)) bson_append_utf8(d, "raw", (const char *)req->body, req->body_len);
    else bson_append_binary(d, "raw_bin", 0, req->body, req->body_len);
    if (body_root) {
        size_t skipped = 0;
        int rc = json_to_bson_append(d, "body", body_root, &skipped);
        if (rc != 0) { bson_free(d); return rc; }
        if (skipped) bson_append_int32(d, "body_skipped_keys", skipped > INT32_MAX ? INT32_MAX : (int32_t)skipped);
    }
    if (body_error) bson_append_cstr(d, "body_error", body_error);
    int rc = bson_finish(d);
    if (rc != 0) bson_free(d);
    return rc;
}


/* ---- D9b token cache + D13 hit counters: per worker thread, no locking, no per-hit malloc ---- */
#define TC_SLOTS 1024
#define TC_PROBE 8
#define HC_SLOTS 256
#define EVENT_MAX_BSON ((16u << 20) - (16u << 10))   /* mongod maxBsonObjectSize (16 MiB), with headroom for its own overhead */
typedef struct {
    char tok[TOKEN_STR_LEN]; uint8_t used, alert, ws, email; uint8_t oid[12]; uint8_t cat_n, to_n; char cat[24]; uint64_t epoch;
    char to[RULE_EMAIL_MAX + 1];   /* D62 email_to (to_n <= 254) */
} tc_ent;
_Static_assert(sizeof(((hook_wh *)0)->to) == RULE_EMAIL_MAX + 1, "hook_wh.to holds one email_to");
typedef struct { uint8_t used; uint8_t oid[12]; int64_t pending; int64_t last_ts; } hc_ent;
static _Thread_local tc_ent t_cache[TC_SLOTS];
static _Thread_local hc_ent t_hits[HC_SLOTS];
static _Thread_local int64_t t_last_flush;
static _Thread_local int t_hits_pending;

static inline unsigned tc_hash(const char *t) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < TOKEN_STR_LEN; i++) h = (h ^ (uint8_t)t[i]) * 16777619u;
    return h & (TC_SLOTS - 1);
}
static inline tc_ent *tc_lookup(const char *tok, uint64_t epoch) {
    unsigned h = tc_hash(tok);
    for (unsigned i = 0; i < TC_PROBE; i++) {
        tc_ent *e = &t_cache[(h + i) & (TC_SLOTS - 1)];
        if (e->used && e->epoch == epoch && memcmp(e->tok, tok, TOKEN_STR_LEN) == 0) return e;
    }
    return NULL;
}
static void tc_insert(const char *tok, const hook_wh *w, uint64_t epoch) {
    unsigned h = tc_hash(tok);
    tc_ent *v = &t_cache[h];
    for (unsigned i = 0; i < TC_PROBE; i++) {
        tc_ent *e = &t_cache[(h + i) & (TC_SLOTS - 1)];
        if (!e->used || e->epoch != epoch || memcmp(e->tok, tok, TOKEN_STR_LEN) == 0) { v = e; break; }
    }
    secure_zero(v, sizeof *v);   /* wipe whatever token it held */
    memcpy(v->tok, tok, TOKEN_STR_LEN);
    memcpy(v->oid, w->oid, 12);
    v->alert = w->alert ? 1 : 0;
    v->ws = w->ws ? 1 : 0;
    v->email = w->email ? 1 : 0;
    v->to_n = (uint8_t)(w->to_n <= RULE_EMAIL_MAX ? w->to_n : 0);
    memcpy(v->to, w->to, v->to_n);
    v->cat_n = (uint8_t)(w->cat_n < sizeof v->cat ? w->cat_n : sizeof v->cat);
    memcpy(v->cat, w->cat, v->cat_n);
    v->epoch = epoch;
    v->used = 1;
}

static int hc_flush(mongo_conn *db, int final);
static void hc_add(mongo_conn *db, const uint8_t oid[12], int64_t ts) {
    for (int pass = 0; pass < 2; pass++) {
        hc_ent *free_e = NULL;
        for (int i = 0; i < HC_SLOTS; i++) {
            hc_ent *e = &t_hits[i];
            if (e->used && memcmp(e->oid, oid, 12) == 0) { e->pending++; e->last_ts = ts; t_hits_pending = 1; return; }
            if (!e->used && !free_e) free_e = e;
        }
        if (free_e) {
            free_e->used = 1; memcpy(free_e->oid, oid, 12); free_e->pending = 1; free_e->last_ts = ts;
            t_hits_pending = 1;
            return;
        }
        if (pass == 0) (void)hc_flush(db, 0);   /* table full: flush now to make room */
    }
}

static int hc_flush(mongo_conn *db, int final) {
    (void)final;
    if (!db) return -EPIPE;
    int left = 0;
    for (int i = 0; i < HC_SLOTS; i++) {
        hc_ent *e = &t_hits[i];
        if (!e->used) continue;
        bson_t flt, upd;
        bson_init(&flt);
        bson_init(&upd);
        bson_append_oid(&flt, "_id", e->oid);
        bson_append_doc_begin(&upd, "$inc");
        bson_append_int64(&upd, "hit_count", e->pending);
        bson_append_doc_end(&upd);
        bson_append_doc_begin(&upd, "$set");
        bson_append_datetime(&upd, "last_hit_at", e->last_ts);
        bson_append_doc_end(&upd);
        int r1 = bson_finish(&flt), r2 = bson_finish(&upd), rc = -EIO;
        if (r1 == 0 && r2 == 0) rc = mongo_update_one(db, "webhooks", &flt, &upd);
        bson_free(&flt);
        bson_free(&upd);
        if (rc == 0 || rc == -ENOENT) memset(e, 0, sizeof *e);   /* ENOENT: webhook deleted, drop */
        else { siem_log("mongo update webhook counters failed: %s", strerror(-rc)); left = 1; if (rc == -EPIPE) break; }
    }
    t_hits_pending = left;
    return left ? -EIO : 0;
}

/* D59 group commit: per-worker batch of built events. Config is set once before the workers start. */
typedef struct { bson_t ev; uint64_t ticket; uint8_t eoid[12], woid[12]; char cat[24]; size_t cat_n; int alert; scan_hit hit; int64_t ts; } bent;
static int g_bmax = 256, g_bwait = 2000;
static size_t g_bbytes = 4194304;
static __thread bent *t_b;
static __thread const bson_t **t_bdocs;
static __thread int *t_berr, t_bn;
static __thread size_t t_bsz;
static __thread int64_t t_bt0;   /* µs (monotonic) of the oldest entry */
static void flood_log(void);
void hook_worker_tick(void *db, int final) {
    if (final && t_b) {   /* net flushed already; anything left had no flusher */
        for (int i = 0; i < t_bn; i++) bson_free(&t_b[i].ev);
        t_bn = 0; t_bsz = 0;
        free(t_b); free(t_bdocs); free(t_berr);
        t_b = NULL; t_bdocs = NULL; t_berr = NULL;
    }
    flood_log();   /* M13 D60, at most every 30 s */
    if (!t_hits_pending) return;
    int64_t t = now_ms();
    if (!final && t - t_last_flush < 1000) return;
    t_last_flush = t;
    (void)hc_flush((mongo_conn *)db, final);
}

/* D9b lookup. 1 = found; 0 = resp holds the 404 (identical for malformed/unknown: no oracle) or a 503. */
int hook_resolve(const http_req *req, http_resp *resp, str_t tok, int ws, hook_wh *w) {
    memset(w, 0, sizeof *w);
    /* Malformed and unknown tokens get the identical 404 (no oracle); malformed ones never hit the DB. */
    if (!token_validate(tok)) return not_found(resp);
    if (!db_ready(req, resp)) return 0;
    char token[TOKEN_STR_LEN + 1];
    memcpy(token, tok.p, TOKEN_STR_LEN);
    token[TOKEN_STR_LEN] = '\0';
    /* Read the epoch BEFORE the find: a delete that lands in between bumps it, so the entry we fill is stale-on-arrival. */
    uint64_t epoch = atomic_load_explicit(&webhook_epoch, memory_order_acquire);
    tc_ent *ce = tc_lookup(token, epoch);
    if (ce) {
        memcpy(w->oid, ce->oid, 12); w->alert = ce->alert; w->ws = ce->ws; w->cat_n = ce->cat_n; memcpy(w->cat, ce->cat, ce->cat_n); w->found = 1;
        w->email = ce->email; w->to_n = ce->to_n; memcpy(w->to, ce->to, ce->to_n); w->to[w->to_n] = '\0';
    } else {
        bson_t f;
        bson_init(&f);
        bson_append_cstr(&f, "token", token);
        int rc0 = bson_finish(&f);
        if (rc0 == 0) rc0 = mongo_find(req->db, "webhooks", &f, NULL, 1, wh_lookup_cb, w);
        bson_free(&f);
        if (rc0 != 0) { secure_zero(token, sizeof token); return rc0 == -ENOMEM ? -ENOMEM : db_error(req, resp, "find webhook", rc0); }
        if (!w->found) { secure_zero(token, sizeof token); return not_found(resp); }   /* misses are never cached */
        tc_insert(token, w, epoch);
    }
    secure_zero(token, sizeof token);
    if (ws >= 0 && w->ws != !!ws) { w->found = 0; return not_found(resp); }   /* D45: wrong transport = unknown token (ws < 0: internal, any) */
    return 1;
}

/* M13 D60: the hit alert's D62 email fields, from the resolved webhook. */
static inline void wh_hit(const hook_wh *w, scan_hit *h) {
    h->email = w->email;
    h->to_n = w->to_n <= RULE_EMAIL_MAX ? w->to_n : 0;
    memcpy(h->to, w->to, h->to_n);
    h->to[h->to_n] = '\0';
}

/* M13 D60 flood guard, shared by every worker of the process: per webhook, at most g_amax hit alerts in one
 * monotonic second. Slots are reused once their second has passed and their suppressed count was logged. */
#define FL_SLOTS 1024
#define FL_PROBE 16
#define FL_LOG_MS 30000
typedef struct { uint8_t oid[12]; uint8_t used; int64_t sec; uint32_t n; uint64_t supp; } fl_ent;
static fl_ent g_fl[FL_SLOTS];
static pthread_mutex_t g_fl_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int g_amax = 100;
static _Atomic int64_t g_fl_last;   /* monotonic ms of the last suppression log */
static _Atomic int g_fl_any;        /* something to log */

int hook_alert_config(int max_per_sec) {
    if (max_per_sec < 0) return -EINVAL;
    atomic_store(&g_amax, max_per_sec);
    return 0;
}

static int64_t mono_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* 1 = write the hit alert; 0 = over the limit (counted for the log). */
static int flood_allow(const uint8_t woid[12]) {
    int max = atomic_load_explicit(&g_amax, memory_order_relaxed);
    if (max == 0) return 1;
    int64_t sec = mono_ms() / 1000;
    unsigned h = 2166136261u;
    for (int i = 0; i < 12; i++) h = (h ^ woid[i]) * 16777619u;
    int ok = 1;
    pthread_mutex_lock(&g_fl_mu);
    fl_ent *e = NULL, *free_e = NULL;
    for (unsigned i = 0; i < FL_PROBE; i++) {
        fl_ent *c = &g_fl[(h + i) & (FL_SLOTS - 1)];
        if (c->used && memcmp(c->oid, woid, 12) == 0) { e = c; break; }
        if (!free_e && (!c->used || (c->sec != sec && c->supp == 0))) free_e = c;
    }
    if (!e && free_e) {   /* new (or recycled stale) slot */
        e = free_e;
        memcpy(e->oid, woid, 12); e->used = 1; e->sec = sec; e->n = 0; e->supp = 0;
    }
    if (e) {   /* no slot (>16 busy webhooks on one probe run): fail open, the alert is written */
        if (e->sec != sec) { e->sec = sec; e->n = 0; }
        if (e->n < (uint32_t)max) e->n++;
        else { e->supp++; ok = 0; }
    }
    pthread_mutex_unlock(&g_fl_mu);
    if (!ok) atomic_store_explicit(&g_fl_any, 1, memory_order_relaxed);
    return ok;
}

/* Every 30 s (any worker): one line per throttled webhook, by its 6-char id only, then the counts restart. */
static void flood_log(void) {
    if (!atomic_load_explicit(&g_fl_any, memory_order_relaxed)) return;
    int64_t t = mono_ms(), last = atomic_load(&g_fl_last);
    if (t - last < FL_LOG_MS || !atomic_compare_exchange_strong(&g_fl_last, &last, t)) return;
    atomic_store(&g_fl_any, 0);
    struct { char id[7]; uint64_t n; } out[32];
    int k = 0;
    uint64_t rest = 0;
    pthread_mutex_lock(&g_fl_mu);
    for (int i = 0; i < FL_SLOTS; i++) {
        fl_ent *e = &g_fl[i];
        if (!e->used || !e->supp) continue;
        if (k < (int)SIEM_ARRAY_LEN(out)) {
            oid_short(e->oid, out[k].id);
            out[k++].n = e->supp;
        } else rest += e->supp;
        e->supp = 0;
    }
    pthread_mutex_unlock(&g_fl_mu);
    int max = atomic_load(&g_amax);
    for (int i = 0; i < k; i++)
        siem_log("hit alerts suppressed: webhook %s... %llu in 30 s (limit now %d/s; events stored)", out[i].id,
                 (unsigned long long)out[i].n, max);
    if (rest) siem_log("hit alerts suppressed: %llu more on other webhooks", (unsigned long long)rest);
}

/* I6 side effects of an inserted event + the 202 (shared by the inline and the batch path). */
static int accepted(mongo_conn *db, const uint8_t eoid[12], const uint8_t woid[12], const char *cat, size_t cat_n, const scan_hit *hit,
                    int64_t ts, const uint8_t *body, size_t body_len, http_resp *resp) {
    /* D13: counters are aggregated per worker and flushed by hook_worker_tick (best-effort, <=1 s lag). */
    hc_add(db, woid, ts);
    char eh[25];
    bson_oid_to_hex(eoid, eh);
    if (hit && !flood_allow(woid)) hit = NULL;   /* D60: over the per-webhook rate: the event stays, no alert */
    scan_submit(eoid, woid, cat, cat_n, hit, body, body_len);
    char out[96];
    int n = snprintf(out, sizeof out, "{\"status\":\"accepted\",\"id\":\"%s\"}", eh);
    if (n < 0 || (size_t)n >= sizeof out) return -EIO;
    return resp_json(resp, 202, out, (size_t)n);
}


static int64_t mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

int hook_batch_config(int max_docs, size_t max_bytes, int max_wait_us) {
    if (max_docs < 1 || max_docs > 1000 || max_bytes < 65536 || max_bytes > 16u << 20 || max_wait_us < 0 || max_wait_us > 100000) return -EINVAL;
    g_bmax = max_docs; g_bbytes = max_bytes; g_bwait = max_wait_us;
    return 0;
}

static __thread int t_bcap;   /* entries allocated: g_bmax at first use (a later hook_batch_config cannot overflow it) */
static int batch_alloc(void) {
    if (t_b) return 0;
    t_b = calloc((size_t)g_bmax, sizeof *t_b);
    t_bdocs = calloc((size_t)g_bmax, sizeof *t_bdocs);
    t_berr = calloc((size_t)g_bmax, sizeof *t_berr);
    if (t_b && t_bdocs && t_berr) { t_bcap = g_bmax; return 0; }
    free(t_b); free(t_bdocs); free(t_berr);
    t_b = NULL; t_bdocs = NULL; t_berr = NULL;
    return -ENOMEM;
}

static int ingest(const http_req *req, http_resp *resp, str_t tok, const hook_wh *pin, int any_transport) {
    hook_wh w;
    int rc = hook_resolve(req, resp, tok, any_transport ? -1 : pin != NULL, &w);
    if (pin && (rc == 1 || resp->status == 404) &&
        (!w.found || memcmp(w.oid, pin->oid, 12) || w.cat_n != pin->cat_n || memcmp(w.cat, pin->cat, w.cat_n)))   /* M13: a PATCH (alert/email) keeps WS clients */
        return HOOK_GONE;
    if (rc != 1) return rc;
    char token[TOKEN_STR_LEN + 1];
    memcpy(token, tok.p, TOKEN_STR_LEN);
    token[TOKEN_STR_LEN] = '\0';

    /* Optional parsed copy for JSON payloads. */
    json_doc *jd = NULL;
    const json_val *jroot = NULL;
    const char *body_err = NULL;   /* PLAN.md ingest rule: never reject, record why `body` is absent */
    if (req->body_len && is_json_ct(req->content_type)) {
        if (json_parse((const char *)req->body, req->body_len, &jd) != 0) {
            jd = NULL;
            body_err = "invalid_json";
        } else {
            json_type t = json_typeof(json_root(jd));
            if (t == JSON_OBJ || t == JSON_ARR) jroot = json_root(jd);
            else body_err = "json_not_object_or_array";
        }
    }

    uint8_t eoid[12];
    if ((rc = bson_oid_generate(eoid)) != 0) { json_free(jd); return -EIO; }
    int64_t ts = now_ms();
    bson_t ev;
    rc = build_event(&ev, req, w.oid, eoid, token, w.cat, w.cat_n, ts, jroot, body_err);
    if (rc != 0 && rc != -ENOMEM && jroot) rc = build_event(&ev, req, w.oid, eoid, token, w.cat, w.cat_n, ts, NULL, "conversion_failed");  /* no body copy: raw still stored */
    if (rc == 0 && bson_len(&ev) > EVENT_MAX_BSON && jroot) {   /* raw + parsed copy too big: keep raw only */
        bson_free(&ev);
        rc = build_event(&ev, req, w.oid, eoid, token, w.cat, w.cat_n, ts, NULL, "event_too_large");
    }
    json_free(jd);
    if (rc != 0) { secure_zero(token, sizeof token); return rc == -ENOMEM ? -ENOMEM : resp_error(resp, 500, "internal", "internal error"); }
    secure_zero(token, sizeof token);
    if (bson_len(&ev) > EVENT_MAX_BSON) {   /* M12 NIT-4: mongod would refuse it; never sent, so it cannot fail a batch */
        bson_free(&ev);
        return resp_error(resp, 413, "too_large", "event too large to store");
    }
    if (g_bmax > 1 && batch_alloc() == 0 && t_bn < g_bmax && t_bn < t_bcap) {   /* D59: queued; the response comes from hook_batch_flush */
        bent *e = &t_b[t_bn++];
        e->ev = ev;
        e->ticket = 0;
        memcpy(e->eoid, eoid, 12); memcpy(e->woid, w.oid, 12); memcpy(e->cat, w.cat, w.cat_n);
        e->cat_n = w.cat_n; e->alert = w.alert; e->ts = ts;
        if (w.alert) wh_hit(&w, &e->hit);
        if (t_bn == 1) t_bt0 = mono_us();
        t_bsz += bson_len(&ev);
        resp->status = HOOK_PENDING;
        return HOOK_PENDING;
    }
    rc = mongo_insert_one(req->db, "events", &ev);   /* I9: max_docs=1 (or batch full without a flusher) = one insert per event */
    bson_free(&ev);
    if (rc != 0) return db_error(req, resp, "insert event", rc);
    scan_hit hit;
    if (w.alert) wh_hit(&w, &hit);
    return accepted(req->db, eoid, w.oid, w.cat, w.cat_n, w.alert ? &hit : NULL, ts, req->body, req->body_len, resp);
}

int hook_ingest(const http_req *req, http_resp *resp, str_t tok, const hook_wh *pin) {
    return ingest(req, resp, tok, pin, 0);
}

/* M16 D72: the nginx log listener's entry. The request a POST /hook/<tok> with Content-Type application/json and
 * this body would be, from peer `src`, on connection db; no D45 transport check. */
int hook_ingest_local(mongo_conn *db, http_resp *resp, str_t tok, const uint8_t *body, size_t body_len, const char *src) {
    static const char ct[] = "application/json";
    http_req rq;
    memset(&rq, 0, sizeof rq);
    rq.method = HTTP_POST;
    rq.path = (str_t){ "/hook/", 6 };
    rq.content_type = (str_t){ ct, sizeof ct - 1 };
    rq.body = body;
    rq.body_len = body_len;
    rq.db = db;
    if (!src || strlen(src) >= sizeof rq.peer_ip) return -EINVAL;
    memcpy(rq.peer_ip, src, strlen(src) + 1);
    return ingest(&rq, resp, tok, NULL, 1);
}

void hook_batch_bind(uint64_t ticket) { if (t_bn) t_b[t_bn - 1].ticket = ticket; }
int  hook_batch_full(void) { return t_bn && (t_bn >= g_bmax || t_bn >= t_bcap || t_bsz >= g_bbytes); }
int  hook_batch_due(int idle) { return t_bn && (idle || g_bwait == 0 || mono_us() - t_bt0 >= g_bwait); }

/* One insertMany for the worker's batch, then per entry (in arrival order): I6 side effects only for inserted docs,
 * and done() with the response the inline path would have produced (I3/I4). A conn that closed after the events were queued
 * (hc_flush, a failed find) gets ONE reconnect: nothing of this batch was sent yet, so no duplicate risk. Never resend (I4). */
void hook_batch_flush(mongo_conn *db, hook_done_fn done, void *ctx) {
    int n = t_bn, rc = -EPIPE;
    if (!n) return;
    for (int i = 0; i < n; i++) { t_bdocs[i] = &t_b[i].ev; t_berr[i] = -EPIPE; }
    if (db && !mongo_is_open(db)) {
        int r0 = mongo_reconnect(db);
        if (r0 != 0) siem_log("mongo_reconnect before batch insert failed: %s", strerror(-r0));
    }
    if (db && mongo_is_open(db)) rc = mongo_insert_many_ex(db, "events", t_bdocs, n, t_berr);
    if (rc != 0) {
        int bad = 0;
        for (int i = 0; i < n; i++) bad += t_berr[i] != 0;
        siem_log("mongo insert events batch: %d of %d failed: %s (%s)", bad, n, strerror(-rc), db ? mongo_last_error(db) : "no connection");
    }
    for (int i = 0; i < n; i++) {
        bent *e = &t_b[i];
        http_resp r = { 0 };
        int x;
        if (t_berr[i] == 0) {
            bson_iter it;
            str_t s = { "", 0 };
            const uint8_t *body = NULL;
            size_t bl = 0;
            uint8_t st;
            if (bson_find(bson_data(&e->ev), bson_len(&e->ev), "raw", &it) == 1 && bson_iter_utf8(&it, &s) == 0) { body = (const uint8_t *)s.p; bl = s.n; }
            else if (bson_find(bson_data(&e->ev), bson_len(&e->ev), "raw_bin", &it) == 1) (void)bson_iter_binary(&it, &st, &body, &bl);
            x = accepted(db, e->eoid, e->woid, e->cat, e->cat_n, e->alert ? &e->hit : NULL, e->ts, body, bl, &r);
        } else x = db_fail(db, &r, t_berr[i]);
        if (x < 0) { buf_reset(&r.body); buf_reset(&r.extra); r.nextra = 0; (void)resp_error(&r, 500, "internal", "internal error"); }
        if (e->ticket) done(ctx, e->ticket, &r);
        http_resp_free(&r);
        bson_free(&e->ev);
    }
    t_bn = 0;
    t_bsz = 0;
}

static int h_hook(const http_req *req, http_resp *resp) {
    static const char P[] = "/hook/";
    str_t tok = { "", 0 };
    if (req->path.n >= sizeof P - 1) { tok.p = req->path.p + sizeof P - 1; tok.n = req->path.n - (sizeof P - 1); }
    return hook_ingest(req, resp, tok, NULL);
}


void hook_register(void) {
    int rc = router_add(HTTP_POST, "/hook/", ROUTE_PREFIX, h_hook);
    if (rc != 0) siem_log("router_add /hook/: %s", strerror(-rc));
}

/* ------------------------------------------------------------------ D34 meta gen */

int meta_gen_bump(mongo_conn *c, const char *field) {
    if (!c || !field) return -EINVAL;
    bson_t cmd;
    bson_init(&cmd);
    bson_append_cstr(&cmd, "update", "meta");
    bson_append_array_begin(&cmd, "updates");
      bson_append_doc_begin(&cmd, "0");
        bson_append_doc_begin(&cmd, "q"); bson_append_cstr(&cmd, "_id", "gen"); bson_append_doc_end(&cmd);
        bson_append_doc_begin(&cmd, "u");
          bson_append_doc_begin(&cmd, "$inc"); bson_append_int64(&cmd, field, 1); bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_bool(&cmd, "upsert", 1);
      bson_append_doc_end(&cmd);
    bson_append_array_end(&cmd);
    buf_t reply = { 0 };
    int rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(c, &cmd, &reply);
    bson_free(&cmd);
    buf_free(&reply);
    if (rc != 0) siem_log("meta gen %s bump failed: %s (%s)", field, strerror(-rc), mongo_last_error(c));
    return rc;
}

typedef struct { int64_t w, r; } gen_pair;
static int gen_cb(const uint8_t *doc, size_t len, void *ud) {
    gen_pair *g = ud;
    bson_iter it;
    if (bson_iter_init(&it, doc, len) != 0) return 1;
    while (bson_iter_next(&it) > 0) {
        if (!strcmp(it.key, "webhooks")) (void)bson_iter_as_int64(&it, &g->w);
        else if (!strcmp(it.key, "rules")) (void)bson_iter_as_int64(&it, &g->r);
    }
    return 1;
}

static pthread_t g_thr;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv;
static int g_on, g_stop;
static gen_pair g_last = { -1, -1 };   /* poll thread only (and hook_gen_start before it exists) */

static void gen_poll(void) {
    mongo_conn *c = dbpool_get(2000);
    if (!c) return;
    gen_pair g = { 0, 0 };   /* no meta doc yet = generation 0 */
    bson_t q;
    bson_init(&q);
    bson_append_cstr(&q, "_id", "gen");
    int rc = bson_finish(&q);
    if (rc == 0) rc = mongo_find_ex(c, "meta", &q, NULL, NULL, 1, 2000, gen_cb, &g);
    bson_free(&q);
    if (rc != 0) siem_log("meta gen poll failed: %s (%s)", strerror(-rc), mongo_last_error(c));
    else {
        if (g.w != g_last.w) { atomic_store_explicit(&webhook_epoch, (uint64_t)g.w, memory_order_release); g_last.w = g.w; }
        /* Read gen before rebuilding: a rule change landing during the rebuild shows up as a new gen next poll. */
        if (g.r != g_last.r && (rc = rules_rebuild(c)) == 0) g_last.r = g.r;
        else if (rc != 0) siem_log("rules rebuild failed, retry next poll: %s", strerror(-rc));
    }
    dbpool_put(c, !mongo_is_open(c));
}

static void *gen_loop(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    while (!g_stop) {
        struct timespec dl;
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += 1;
        while (!g_stop && pthread_cond_timedwait(&g_cv, &g_mu, &dl) != ETIMEDOUT) {}
        if (g_stop) break;
        pthread_mutex_unlock(&g_mu);
        gen_poll();
        pthread_mutex_lock(&g_mu);
    }
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

int hook_gen_start(void) {
    if (g_on) return -EALREADY;
    gen_poll();   /* startup: rules loaded before the listener opens (when mongo is up) */
    pthread_condattr_t ca;
    if (pthread_condattr_init(&ca) != 0) return -ENOMEM;
    int rc = pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    if (rc == 0) rc = pthread_cond_init(&g_cv, &ca);
    pthread_condattr_destroy(&ca);
    if (rc != 0) return -rc;
    g_stop = 0;
    if ((rc = pthread_create(&g_thr, NULL, gen_loop, NULL)) != 0) { pthread_cond_destroy(&g_cv); return -rc; }
    g_on = 1;
    return 0;
}

void hook_gen_stop(void) {
    if (!g_on) return;
    pthread_mutex_lock(&g_mu);
    g_stop = 1;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mu);
    pthread_join(g_thr, NULL);
    pthread_cond_destroy(&g_cv);
    g_on = 0;
}
