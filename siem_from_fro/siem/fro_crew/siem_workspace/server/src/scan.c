/* scan.c — scan queue + threads. OWNER: crew-1.
 * One scan_ctx per thread (scratch + held snapshot); the ingest worker has its own for inline scans. */
#include "scan.h"
#include "bson.h"
#include "dbpool.h"
#include "net.h"
#include "rules.h"
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

#define QUEUE_MAX_BYTES ((size_t)64 << 20)
#define MAX_HITS 64      /* alerts per event; more are dropped (rate-limited log) */
_Static_assert(sizeof(((scan_hit *)0)->to) == RULE_EMAIL_MAX + 1, "scan_hit.to holds one email_to");

typedef struct qitem {
    struct qitem *next;
    uint8_t eoid[12], woid[12];
    char cat[24];
    int hit, scan;   /* M13: write a hit alert (h); match the rules */
    scan_hit h;
    size_t n;
    uint8_t body[];
} qitem;

static pthread_mutex_t q_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t q_cv = PTHREAD_COND_INITIALIZER;
static qitem *q_head, *q_tail;
static size_t q_bytes;
static int q_stop;
static pthread_t g_thr[64];
static int g_nthr;

#define BATCH_ITEMS 64   /* queue items popped (and alert inserts merged) per lock round */

/* Per-rule state for the event being scanned; valid only while gen == scan_ctx.pass (no clearing per event). */
typedef struct rstate { uint32_t gen; uint8_t dead; size_t off; } rstate;

/* alert docs collected by scan_one, sent by batch_flush in one insert */
typedef struct scan_ctx {
    rules_snap *snap; ac_scratch *sc; uint64_t gen;
    rstate *rs; int *touched; int ntouched; uint32_t pass;   /* rs, touched: snap->n entries */
    bson_t *docs; const bson_t **ptrs; int ndocs, cap;
} scan_ctx;
static _Thread_local scan_ctx t_ctx;

static void ctx_drop(scan_ctx *x) {
    ac_scratch_free(x->sc);
    rules_release(x->snap);
    free(x->rs); free(x->touched);
    x->sc = NULL; x->snap = NULL; x->rs = NULL; x->touched = NULL;
}

/* Re-takes the snapshot only when it was republished. 0 = ready to scan, <0 = nothing to scan with. */
static int ctx_refresh(scan_ctx *x) {
    uint64_t g = rules_gen();
    if (x->snap && g == x->gen) return 0;
    ctx_drop(x);
    x->gen = g;
    x->snap = rules_acquire();
    int rc = !x->snap || x->snap->n == 0 ? -ENOENT : ac_scratch_new(x->snap->ac, &x->sc);
    if (rc == 0) {
        x->rs = calloc((size_t)x->snap->n, sizeof *x->rs);
        x->touched = malloc((size_t)x->snap->n * sizeof *x->touched);
        x->pass = 0;
        if (!x->rs || !x->touched) rc = -ENOMEM;
    }
    if (rc != 0) ctx_drop(x);   /* retry on the next event rather than scan half set up */
    return rc;
}

/* D36: a term hit only updates its rule; whether the rule fires is decided after the whole scan. */
static int hit_cb(int idx, size_t start, void *ud) {
    scan_ctx *x = ud;
    const rule_term *t = &x->snap->term[idx];
    rstate *s = &x->rs[t->rule];
    if (s->gen != x->pass) { s->gen = x->pass; s->dead = 0; s->off = SIZE_MAX; x->touched[x->ntouched++] = t->rule; }
    if (t->absent) s->dead = 1;
    else if (start < s->off) s->off = start;
    return 0;   /* never stop early: an absent term may still come */
}

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void log_limited(const char *what, int rc) {
    static _Thread_local time_t last;
    time_t t = time(NULL);
    if (t != last) { last = t; siem_log("scan: %s: %s", what, strerror(-rc)); }
}

static void batch_free(scan_ctx *x) {
    free(x->docs); free(x->ptrs);
    x->docs = NULL; x->ptrs = NULL; x->ndocs = x->cap = 0;
}

/* One insert for everything collected so far; docs are freed either way. */
static void batch_flush(scan_ctx *x) {
    if (x->ndocs == 0) return;
    mongo_conn *c = dbpool_get(2000);
    int rc = -EAGAIN;
    if (c) {
        for (int i = 0; i < x->ndocs; i++) x->ptrs[i] = &x->docs[i];
        rc = mongo_insert_many(c, "alerts", x->ptrs, x->ndocs);
        dbpool_put(c, !mongo_is_open(c));
    }
    if (rc != 0) log_limited(c ? "insert alerts" : "alerts lost, no db connection", rc);
    for (int i = 0; i < x->ndocs; i++) bson_free(&x->docs[i]);
    x->ndocs = 0;
}

/* Scans body and leaves the rules that fire in x->touched[0..return) (<= MAX_HITS); <0 = nothing to report. */
static int match(scan_ctx *x, const uint8_t woid[12], const uint8_t *body, size_t n) {
    int rc = ctx_refresh(x);
    if (rc != 0) return rc;
    if (++x->pass == 0) { memset(x->rs, 0, (size_t)x->snap->n * sizeof *x->rs); x->pass = 1; }   /* gen wrapped */
    x->ntouched = 0;
    if ((rc = ac_scan(x->snap->ac, x->sc, body, n, hit_cb, x)) < 0) { log_limited("ac_scan", rc); return rc; }
    int nf = 0;
    for (int i = 0; i < x->ntouched; i++) {
        const rstate *s = &x->rs[x->touched[i]];
        const rule_meta *m = &x->snap->meta[x->touched[i]];
        if (s->dead || s->off == SIZE_MAX) continue;        /* an absent term hit, or only absent terms touched it */
        if (!rules_src_has(x->snap->src + m->src_off, m->nsrc, woid)) continue;   /* D49 source scope */
        if (nf == MAX_HITS) { log_limited("alerts per event capped", -E2BIG); break; }
        x->touched[nf++] = x->touched[i];
    }
    return nf;
}

int scan_match(const uint8_t woid[12], const uint8_t *body, size_t n, int *rule, size_t *off, int max) {
    int nf = match(&t_ctx, woid, body, n);
    for (int i = 0; i < nf && i < max; i++) { rule[i] = t_ctx.touched[i]; off[i] = t_ctx.rs[rule[i]].off; }
    return nf < max ? nf : max;
}

/* Room for one more alert doc in x's batch; NULL (logged) on ENOMEM. */
static bson_t *doc_slot(scan_ctx *x) {
    if (x->ndocs == x->cap) {
        int nc = x->cap ? x->cap * 2 : 256;
        bson_t *nd = realloc(x->docs, (size_t)nc * sizeof *nd);
        if (nd) x->docs = nd;
        const bson_t **np = nd ? realloc(x->ptrs, (size_t)nc * sizeof *np) : NULL;
        if (np) x->ptrs = np;
        if (!np) { log_limited("alert lost", -ENOMEM); return NULL; }
        x->cap = nc;
    }
    return &x->docs[x->ndocs];
}

static void doc_commit(scan_ctx *x, bson_t *d) {
    int rc = bson_finish(d);
    if (rc == 0) x->ndocs++;
    else { bson_free(d); log_limited("build alert", rc); }
}

/* M13 D60 hit alert (the webhook has alert_on_hit), then D61 rule alerts: all notify:true, status:"open", kind set
 * (D65: the mailer throttles on kind + rule_id / webhook_id). hit = NULL: no hit alert; scan = 0: no rule scan. */
static void scan_one(scan_ctx *x, const uint8_t eoid[12], const uint8_t woid[12], const char cat[24],
                     const scan_hit *hit, int scan, const uint8_t *body, size_t n) {
    static const char *const MODES[] = { "simple", "hex", "basic" };
    uint8_t aoid[12];
    bson_t *d;
    if (hit && (d = doc_slot(x))) {
        bson_init(d);
        if (bson_oid_generate(aoid) == 0) bson_append_oid(d, "_id", aoid);
        bson_append_cstr(d, "kind", "hit");
        bson_append_null(d, "rule_id");
        bson_append_cstr(d, "rule_name", "Endpoint hit");
        bson_append_cstr(d, "mode", "hit");
        bson_append_oid(d, "event_id", eoid);
        bson_append_oid(d, "webhook_id", woid);
        bson_append_cstr(d, "category", cat);
        bson_append_datetime(d, "matched_at", now_ms());
        bson_append_bool(d, "notify", 1);
        bson_append_cstr(d, "status", "open");
        alert_email_append(d, hit->email, hit->to, hit->to_n);
        doc_commit(x, d);
    }
    if (!scan) return;
    int nf = match(x, woid, body, n);
    for (int i = 0; i < nf; i++) {
        const rstate *s = &x->rs[x->touched[i]];
        const rule_meta *m = &x->snap->meta[x->touched[i]];
        if (!(d = doc_slot(x))) return;
        bson_init(d);
        if (bson_oid_generate(aoid) == 0) bson_append_oid(d, "_id", aoid);
        bson_append_cstr(d, "kind", "rule");
        bson_append_oid(d, "rule_id", m->oid);
        bson_append_cstr(d, "rule_name", m->name);
        bson_append_cstr(d, "mode", MODES[m->mode < SIEM_ARRAY_LEN(MODES) ? m->mode : 0]);
        bson_append_int64(d, "offset", (int64_t)s->off);
        bson_append_oid(d, "event_id", eoid);
        bson_append_oid(d, "webhook_id", woid);
        bson_append_cstr(d, "category", cat);
        bson_append_datetime(d, "matched_at", now_ms());
        bson_append_bool(d, "notify", 1);   /* D61: rule matches always alert */
        bson_append_cstr(d, "status", "open");
        alert_email_append(d, m->email, m->to, m->to_n);
        doc_commit(x, d);
    }
}

static void *scan_thread_main(void *arg) {
    (void)arg;
    scan_ctx *x = &t_ctx;
    for (;;) {
        pthread_mutex_lock(&q_mu);
        while (!q_head && !q_stop) pthread_cond_wait(&q_cv, &q_mu);
        if (!q_head) { pthread_mutex_unlock(&q_mu); break; }   /* stopping and drained */
        qitem *list = q_head, **link = &list;
        for (int k = 0; k < BATCH_ITEMS && *link; k++) { q_bytes -= sizeof **link + (*link)->n; link = &(*link)->next; }
        q_head = *link; *link = NULL;
        if (!q_head) q_tail = NULL;
        pthread_mutex_unlock(&q_mu);
        while (list) {
            qitem *q = list;
            list = q->next;
            scan_one(x, q->eoid, q->woid, q->cat, q->hit ? &q->h : NULL, q->scan, q->body, q->n);
            free(q);
        }
        batch_flush(x);
    }
    ctx_drop(x);
    batch_free(x);
    return NULL;
}

int scan_start(int nthreads) {
    if (nthreads <= 0) { long n = sysconf(_SC_NPROCESSORS_ONLN); nthreads = n < 1 ? 1 : (int)n; }
    if (nthreads > 64) nthreads = 64;
    void *(*scan_fn)(void *) = scan_thread_main;   /* user-mandated: threads start from a function pointer */
    for (int i = 0; i < nthreads; i++) {
        int rc = pthread_create(&g_thr[i], NULL, scan_fn, NULL);
        if (rc != 0) { siem_log("scan: pthread_create: %s", strerror(rc)); scan_stop(); return -rc; }
        g_nthr++;
    }
    siem_log("scan: %d thread(s)", g_nthr);
    return 0;
}

void scan_submit(const uint8_t eoid[12], const uint8_t woid[12], const char *cat, size_t cat_n, const scan_hit *hit,
                 const uint8_t *body, size_t n) {
    int scan = rules_count() != 0;
    if ((!scan && !hit) || cat_n >= sizeof(((qitem *)0)->cat)) return;
    if (!scan) n = 0;   /* hit alert only: the body is not needed */
    qitem *q = NULL;
    size_t cost = sizeof *q + n;
    pthread_mutex_lock(&q_mu);
    int room = g_nthr > 0 && !q_stop && q_bytes + cost <= QUEUE_MAX_BYTES;
    if (room) q_bytes += cost;
    pthread_mutex_unlock(&q_mu);
    if (room && !(q = malloc(cost))) {
        pthread_mutex_lock(&q_mu); q_bytes -= cost; pthread_mutex_unlock(&q_mu);
    }
    if (!q) {   /* queue full / not running / ENOMEM: backpressure — scan inline, never drop detections */
        char c[24] = { 0 };
        memcpy(c, cat, cat_n);
        scan_one(&t_ctx, eoid, woid, c, hit, scan, body, n);
        batch_flush(&t_ctx);
        return;
    }
    memcpy(q->eoid, eoid, 12); memcpy(q->woid, woid, 12);
    memset(q->cat, 0, sizeof q->cat); memcpy(q->cat, cat, cat_n);
    q->hit = hit != NULL; q->scan = scan;
    if (hit) q->h = *hit;
    q->n = n; q->next = NULL;
    if (n) memcpy(q->body, body, n);
    pthread_mutex_lock(&q_mu);
    if (q_tail) q_tail->next = q; else q_head = q;
    q_tail = q;
    pthread_mutex_unlock(&q_mu);
    pthread_cond_signal(&q_cv);
}

void scan_stop(void) {
    pthread_mutex_lock(&q_mu);
    q_stop = 1;
    pthread_cond_broadcast(&q_cv);
    pthread_mutex_unlock(&q_mu);
    for (int i = 0; i < g_nthr; i++) pthread_join(g_thr[i], NULL);
    g_nthr = 0;
    ctx_drop(&t_ctx);
    batch_free(&t_ctx);
}
