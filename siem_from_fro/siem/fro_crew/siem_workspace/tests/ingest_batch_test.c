/* ingest_batch_test.c — M12/D59 group commit (I1–I9) against a fake mongod on 127.0.0.1 (mongo_fault_test harness).
 * Part A drives hook_ingest/hook_batch_* directly; part B runs net_run over TLS (self-signed cert from the openssl
 * CLI) and checks pipelined order, the per-conn pending cap and close-with-pending.
 * build/run: make -C server test (run from the workspace root). */
#include "mongo.h"
#include "../server/src/http.h"
#include "../server/src/hook.h"
#include "../server/src/net.h"
#include "../server/src/tls.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* ---- fake mongod ---- */
enum { M_OK, M_OK0, M_CLOSE, M_DUPIDX, M_OOBIDX, M_NON, M_BADSUM };
static atomic_int g_mode, g_delay_ms, g_ins_docs, g_ins_cmds, g_max_batch, g_hellos, g_hello_fail, g_drop_next;
static atomic_int g_maxmsg = 48000000;
static atomic_long g_hits, g_max_doc;
static int g_lfd, g_port;
static const uint8_t g_woid[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
static const char TOK[] = "ingestBatchTestToken_0123456789abcdefghijkl";   /* 43 chars, [A-Za-z0-9_-] */
static const char TOKWS[] = "ingestBatchTestTokenWS_123456789abcdefghijk";   /* transport websocket */

static int rd_full(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n) { ssize_t r = recv(fd, b, n, 0); if (r <= 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static int wr_full(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL); if (w <= 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}
static int reply(int fd, uint32_t respto, bson_t *d) {
    int rc = bson_finish(d);
    size_t n = rc ? 0 : 16 + 5 + bson_len(d);
    uint8_t *f = n ? malloc(n) : NULL;
    if (f) {
        put32(f, (uint32_t)n); put32(f + 4, 7); put32(f + 8, respto); put32(f + 12, 2013);
        put32(f + 16, 0); f[20] = 0;
        memcpy(f + 21, bson_data(d), bson_len(d));
        rc = wr_full(fd, f, n);
    } else rc = -1;
    free(f);
    bson_free(d);
    return rc;
}

#define MAXD 4096
/* One OP_MSG: kind-0 command + kind-1 sequences. 0 = replied, -1 = close the socket. */
static int serve_msg(int fd, uint32_t id, const uint8_t *m, size_t n) {
    static __thread const uint8_t *dp[MAXD];
    static __thread size_t dl[MAXD];
    if (n < 10 || m[4] != 0) return -1;
    uint32_t cl; memcpy(&cl, m + 5, 4);
    if (cl < 5 || cl > n - 5) return -1;
    const uint8_t *cmd = m + 5;
    size_t p = 5 + cl;
    int nd = 0;
    while (p < n) {
        if (m[p] != 1 || n - p < 5) return -1;
        uint32_t sl; memcpy(&sl, m + p + 1, 4);
        if (sl < 4 || sl > n - p - 1) return -1;
        size_t q = p + 1 + 4, e = p + 1 + sl;
        while (q < e && m[q]) q++;
        q++;
        while (q + 4 <= e) {
            uint32_t l; memcpy(&l, m + q, 4);
            if (l < 5 || l > e - q || nd >= MAXD) return -1;
            dp[nd] = m + q; dl[nd++] = l; q += l;
        }
        p = e;
    }
    bson_iter it;
    if (bson_iter_init(&it, cmd, cl) || bson_iter_next(&it) != 1) return -1;
    const char *name = it.key;
    bson_t d;
    bson_init(&d);
    if (!strcmp(name, "hello") || !strcasecmp(name, "isMaster")) {
        atomic_fetch_add(&g_hellos, 1);
        if (atomic_load(&g_hello_fail)) { bson_free(&d); return -1; }
        bson_append_bool(&d, "isWritablePrimary", 1);
        bson_append_int32(&d, "maxWireVersion", 17);
        bson_append_int32(&d, "maxMessageSizeBytes", atomic_load(&g_maxmsg));
        bson_append_double(&d, "ok", 1.0);
    } else if (atomic_exchange(&g_drop_next, 0)) {   /* the conn dies under any non-hello command */
        bson_free(&d); return -1;
    } else if (!strcmp(name, "find")) {
        bson_iter ft; str_t fs = {"", 0};
        int ws = bson_find(cmd, cl, "filter.token", &ft) == 1 && bson_iter_utf8(&ft, &fs) == 0 && fs.n == sizeof TOKWS - 1 && !memcmp(fs.p, TOKWS, fs.n);
        bson_append_doc_begin(&d, "cursor");
        bson_append_array_begin(&d, "firstBatch");
        bson_append_doc_begin(&d, "0");
        bson_append_oid(&d, "_id", g_woid);
        bson_append_cstr(&d, "token", ws ? TOKWS : TOK);
        bson_append_cstr(&d, "category", "batchcat");
        bson_append_bool(&d, "alert_on_hit", 0);
        if (ws) bson_append_cstr(&d, "transport", "websocket");
        bson_append_doc_end(&d);
        bson_append_array_end(&d);
        bson_append_int64(&d, "id", 0);
        bson_append_cstr(&d, "ns", "t.webhooks");
        bson_append_doc_end(&d);
        bson_append_double(&d, "ok", 1.0);
    } else if (!strcmp(name, "insert")) {
        int dms = atomic_load(&g_delay_ms);
        if (dms) usleep((useconds_t)dms * 1000);
        atomic_fetch_add(&g_ins_cmds, 1);
        int mx = atomic_load(&g_max_batch);
        while (nd > mx && !atomic_compare_exchange_weak(&g_max_batch, &mx, nd)) {}
        int mode = atomic_load(&g_mode);
        for (int i = 0; i < nd; i++) {
            long md = atomic_load(&g_max_doc);
            while ((long)dl[i] > md && !atomic_compare_exchange_weak(&g_max_doc, &md, (long)dl[i])) {}
        }
        if (mode == M_CLOSE) { bson_free(&d); return -1; }
        if (mode >= M_DUPIDX) {   /* hostile replies: nothing may be acked from them */
            if (mode != M_NON) bson_append_int32(&d, "n", mode == M_DUPIDX ? nd - 2 : mode == M_OOBIDX ? nd - 1 : nd);
            if (mode != M_NON) {
                bson_append_array_begin(&d, "writeErrors");
                for (int e = 0; e < (mode == M_DUPIDX ? 2 : 1); e++) {
                    char k[4] = {(char)('0' + e), 0};
                    bson_append_doc_begin(&d, k);
                    bson_append_int32(&d, "index", mode == M_OOBIDX ? nd : 0);
                    bson_append_int32(&d, "code", 11000);
                    bson_append_doc_end(&d);
                }
                bson_append_array_end(&d);
            }
            bson_append_double(&d, "ok", 1.0);
        } else if (mode == M_OK0) {
            bson_append_double(&d, "ok", 0);
            bson_append_cstr(&d, "errmsg", "not primary");
            bson_append_int32(&d, "code", 10107);
        } else {
            int ok = 0, ne = 0;
            for (int i = 0; i < nd; i++) if (!memmem(dp[i], dl[i], "FAIL", 4)) ok++;
            bson_append_int32(&d, "n", ok);
            if (ok < nd) {
                bson_append_array_begin(&d, "writeErrors");
                for (int i = 0; i < nd; i++) {
                    if (!memmem(dp[i], dl[i], "FAIL", 4)) continue;
                    char k[12]; snprintf(k, sizeof k, "%d", ne++);
                    bson_append_doc_begin(&d, k);
                    bson_append_int32(&d, "index", i);
                    bson_append_int32(&d, "code", 11000);
                    bson_append_cstr(&d, "errmsg", "dup");
                    bson_append_doc_end(&d);
                }
                bson_append_array_end(&d);
            }
            bson_append_double(&d, "ok", 1.0);
            atomic_fetch_add(&g_ins_docs, ok);
        }
    } else if (!strcmp(name, "update")) {
        for (int i = 0; i < nd; i++) {
            bson_iter v; int64_t x;
            if (bson_find(dp[i], dl[i], "u.$inc.hit_count", &v) == 1 && bson_iter_int64(&v, &x) == 0) atomic_fetch_add(&g_hits, x);
        }
        bson_append_int32(&d, "n", nd);
        bson_append_int32(&d, "nModified", nd);
        bson_append_double(&d, "ok", 1.0);
    } else bson_append_double(&d, "ok", 1.0);
    return reply(fd, id, &d);
}
static void *mconn(void *arg) {
    int fd = (int)(intptr_t)arg;
    for (;;) {
        uint8_t h[16];
        if (rd_full(fd, h, 16)) break;
        uint32_t len, id;
        memcpy(&len, h, 4); memcpy(&id, h + 4, 4);
        if (len < 16 + 10 || len > (48u << 20)) break;
        uint8_t *m = malloc(len - 16);
        if (!m) break;
        int rc = rd_full(fd, m, len - 16);
        if (!rc) rc = serve_msg(fd, id, m, len - 16);
        free(m);
        if (rc) break;
    }
    close(fd);
    return NULL;
}
static void *macceptor(void *arg) {
    (void)arg;
    for (;;) {
        int fd = accept(g_lfd, NULL, NULL);
        if (fd < 0) { if (errno == EINTR) continue; return NULL; }
        pthread_t t;
        if (pthread_create(&t, NULL, mconn, (void *)(intptr_t)fd)) { close(fd); continue; }
        pthread_detach(t);
    }
}
static mongo_conn *mconnect(void) {
    mongo_cfg cfg = {.host = "127.0.0.1", .port = g_port, .db = "t", .timeout_ms = 2000};
    mongo_conn *c = NULL;
    return mongo_connect(&cfg, &c) == 0 ? c : NULL;
}

/* ---- part A: hook layer ---- */
typedef struct { int n; uint64_t t[64]; int st[64]; } rec;
static void rec_done(void *ctx, uint64_t ticket, http_resp *r) {
    rec *x = ctx;
    if (x->n < 64) { x->t[x->n] = ticket; x->st[x->n] = r->status; }
    x->n++;
}
static int ingest(mongo_conn *db, const char *body, size_t n, http_resp *resp) {
    http_req q;
    memset(&q, 0, sizeof q);
    q.method = HTTP_POST;
    q.path = (str_t){"/hook/x", 7};
    q.body = (const uint8_t *)body; q.body_len = n;
    q.content_type = (str_t){"text/plain", 10};
    snprintf(q.peer_ip, sizeof q.peer_ip, "127.0.0.1");
    q.db = db;
    memset(resp, 0, sizeof *resp);
    return hook_ingest(&q, resp, (str_t){TOK, sizeof TOK - 1}, NULL);
}
static int ingest_s(mongo_conn *db, const char *body, http_resp *resp) { return ingest(db, body, strlen(body), resp); }

static void part_a(void) {
    /* config ranges (D59) */
    CHECK(hook_batch_config(0, 4194304, 2000) == -EINVAL);
    CHECK(hook_batch_config(1001, 4194304, 2000) == -EINVAL);
    CHECK(hook_batch_config(256, 65535, 2000) == -EINVAL);
    CHECK(hook_batch_config(256, (16u << 20) + 1, 2000) == -EINVAL);
    CHECK(hook_batch_config(256, 4194304, -1) == -EINVAL);
    CHECK(hook_batch_config(256, 4194304, 100001) == -EINVAL);

    mongo_conn *db = mconnect();
    CHECK(db != NULL);
    if (!db) return;
    http_resp r;
    rec x;

    /* I9: max_docs=1 is today's inline insert_one + immediate 202 */
    CHECK(hook_batch_config(1, 65536, 0) == 0);
    int d0 = g_ins_docs, c0 = g_ins_cmds;
    int rc = ingest_s(db, "inline", &r);
    CHECK(rc != HOOK_PENDING && r.status == 202);
    CHECK(g_ins_docs == d0 + 1 && g_ins_cmds == c0 + 1);
    CHECK(!hook_batch_due(1) && !hook_batch_full());
    http_resp_free(&r);
    rc = ingest_s(db, "FAIL inline", &r);
    CHECK(rc != HOOK_PENDING && r.status == 500);
    http_resp_free(&r);

    /* I1/I3/I6: per-doc writeErrors map to their own request, nothing acked before the flush */
    CHECK(hook_batch_config(8, 4194304, 100000) == 0);
    const char *bodies[5] = {"ok0", "FAIL1", "ok2", "FAIL3", "ok4"};
    d0 = g_ins_docs; c0 = g_ins_cmds;
    hook_worker_tick(db, 1);   /* flush the I9 hits first */
    long h0 = g_hits;
    for (int i = 0; i < 5; i++) {
        rc = ingest_s(db, bodies[i], &r);
        CHECK(rc == HOOK_PENDING && r.status == HOOK_PENDING);
        http_resp_free(&r);
        hook_batch_bind((uint64_t)i + 1);
    }
    CHECK(g_ins_cmds == c0);   /* I1: nothing written (or acked) yet */
    CHECK(!hook_batch_full());
    CHECK(!hook_batch_due(0));   /* max_wait 100 ms not reached */
    CHECK(hook_batch_due(1));    /* about to block */
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 5);
    for (int i = 0; i < 5 && i < x.n; i++) {
        CHECK(x.t[i] == (uint64_t)i + 1);
        CHECK(x.st[i] == (i % 2 ? 500 : 202));
    }
    CHECK(g_ins_cmds == c0 + 1 && g_ins_docs == d0 + 3);
    CHECK(!hook_batch_due(1));
    hook_worker_tick(db, 1);
    CHECK(g_hits == h0 + 3);   /* I6: counters only for inserted docs */

    /* I4: whole-batch failure → every request gets the db error, no retry */
    h0 = g_hits; d0 = g_ins_docs; c0 = g_ins_cmds;
    atomic_store(&g_mode, M_OK0);
    for (int i = 0; i < 3; i++) { CHECK(ingest_s(db, "a", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(10 + (uint64_t)i); }
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 3 && x.st[0] == 500 && x.st[1] == 500 && x.st[2] == 500 && x.t[2] == 12);
    CHECK(g_ins_cmds == c0 + 1 && g_ins_docs == d0);
    atomic_store(&g_mode, M_CLOSE);
    for (int i = 0; i < 3; i++) { CHECK(ingest_s(db, "b", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(20 + (uint64_t)i); }
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 3 && x.st[0] == 503 && x.st[1] == 503 && x.st[2] == 503);
    CHECK(g_ins_cmds == c0 + 2);   /* one attempt each */
    atomic_store(&g_mode, M_OK);
    hook_worker_tick(db, 1);
    CHECK(g_hits == h0);
    /* SHOULD-2: the I4 drop left the conn closed; db_ready at the next ingest reconnects */
    CHECK(!mongo_is_open(db));
    int he0 = g_hellos;
    CHECK(ingest_s(db, "after-i4", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(24);
    CHECK(mongo_is_open(db) && g_hellos == he0 + 1);
    /* SHOULD-1: the conn dies between queue and flush (nothing of the batch sent) → one reconnect, then the insert */
    CHECK(ingest_s(db, "rc1", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(25);
    atomic_store(&g_drop_next, 1);
    bson_t f, u;
    bson_init(&f); bson_append_oid(&f, "_id", g_woid); bson_finish(&f);
    bson_init(&u); bson_append_doc_begin(&u, "$set"); bson_append_int32(&u, "x", 1); bson_append_doc_end(&u); bson_finish(&u);
    CHECK(mongo_update_one(db, "webhooks", &f, &u) != 0 && !mongo_is_open(db));
    d0 = g_ins_docs; c0 = g_ins_cmds; he0 = g_hellos;
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 2 && x.st[0] == 202 && x.st[1] == 202 && x.t[0] == 24 && x.t[1] == 25);
    CHECK(g_hellos == he0 + 1 && g_ins_cmds == c0 + 1 && g_ins_docs == d0 + 2);
    /* ... and when that reconnect fails: today's 503 for the batch, nothing sent, exactly one attempt */
    CHECK(ingest_s(db, "rc2", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(26);
    atomic_store(&g_drop_next, 1);
    CHECK(mongo_update_one(db, "webhooks", &f, &u) != 0 && !mongo_is_open(db));
    atomic_store(&g_hello_fail, 1);
    c0 = g_ins_cmds; he0 = g_hellos;
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 1 && x.st[0] == 503 && g_ins_cmds == c0 && g_hellos == he0 + 1);
    atomic_store(&g_hello_fail, 0);
    bson_free(&f); bson_free(&u);

    /* SHOULD-2: hostile insert replies (dup index, out-of-range index, missing n, n+nErr != cnt) → every entry 503, none acked */
    static const int hostile[4] = {M_DUPIDX, M_OOBIDX, M_NON, M_BADSUM};
    CHECK(mongo_reconnect(db) == 0);   /* the failed reconnect above left it closed: settle pending hit counters first */
    hook_worker_tick(db, 1);
    h0 = g_hits;
    for (int m = 0; m < 4; m++) {
        atomic_store(&g_mode, hostile[m]);
        for (int i = 0; i < 4; i++) { CHECK(ingest_s(db, "h", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(70 + (uint64_t)i); }
        memset(&x, 0, sizeof x);
        hook_batch_flush(db, rec_done, &x);
        CHECK(x.n == 4);
        for (int i = 0; i < 4 && i < x.n; i++) CHECK(x.st[i] == 503 && x.t[i] == 70 + (uint64_t)i);
    }
    atomic_store(&g_mode, M_OK);
    hook_worker_tick(db, 1);
    CHECK(g_hits == h0);

    /* I5 byte cap (may overshoot by the last doc) */
    CHECK(hook_batch_config(1000, 65536, 100000) == 0);   /* capacity stays 8 for this thread (allocated above) */
    hook_worker_tick(db, 1);                              /* frees the arrays: next use allocates 1000 */
    static char big[20000];
    memset(big, 'x', sizeof big);
    int k = 0;
    while (!hook_batch_full() && k < 10) { CHECK(ingest(db, big, sizeof big, &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(30 + (uint64_t)k); k++; }
    CHECK(k == 4);   /* 3 × ~20 KB < 64 KiB ≤ 4 × ~20 KB */
    memset(&x, 0, sizeof x);
    d0 = g_ins_docs;
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 4 && x.st[3] == 202 && g_ins_docs == d0 + 4);

    /* I5 max_docs + the full-batch fallback; I7 at the hook layer: ticket 0 = response dropped, insert still done */
    CHECK(hook_batch_config(4, 4194304, 0) == 0);
    hook_worker_tick(db, 1);
    for (int i = 0; i < 4; i++) {
        CHECK(ingest_s(db, "q", &r) == HOOK_PENDING); http_resp_free(&r);
        hook_batch_bind(i == 1 ? 0 : 40 + (uint64_t)i);
        CHECK(hook_batch_due(0));   /* max_wait_us=0 */
    }
    CHECK(hook_batch_full());
    d0 = g_ins_docs;
    rc = ingest_s(db, "overflow", &r);   /* nobody flushed: inline, never unbounded */
    CHECK(rc != HOOK_PENDING && r.status == 202 && g_ins_docs == d0 + 1);
    http_resp_free(&r);
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 3 && x.t[0] == 40 && x.t[1] == 42 && x.t[2] == 43);
    CHECK(g_ins_docs == d0 + 5);

    /* flush with no db: 503 for all, nothing sent */
    CHECK(ingest_s(db, "n", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(50);
    memset(&x, 0, sizeof x);
    c0 = g_ins_cmds;
    hook_batch_flush(NULL, rec_done, &x);
    CHECK(x.n == 1 && x.st[0] == 503 && g_ins_cmds == c0);

    /* SHOULD-2: multi-chunk split (server max message 100000 → 4 events of ~20 KB per OP_MSG), per-doc error in chunk 2 */
    atomic_store(&g_maxmsg, 100000);
    mongo_conn *db2 = mconnect();
    atomic_store(&g_maxmsg, 48000000);
    CHECK(db2 != NULL);
    if (db2) {
        CHECK(hook_batch_config(1000, 4194304, 100000) == 0);
        hook_worker_tick(db2, 1);
        static char chunk[20000];
        for (int i = 0; i < 10; i++) {
            memset(chunk, 'y', sizeof chunk);
            if (i == 5) memcpy(chunk, "FAIL", 4);
            CHECK(ingest(db2, chunk, sizeof chunk, &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(80 + (uint64_t)i);
        }
        d0 = g_ins_docs; c0 = g_ins_cmds;
        atomic_store(&g_max_batch, 0);
        memset(&x, 0, sizeof x);
        hook_batch_flush(db2, rec_done, &x);
        CHECK(x.n == 10 && g_ins_cmds == c0 + 3 && g_max_batch == 4 && g_ins_docs == d0 + 9);
        for (int i = 0; i < 10 && i < x.n; i++) CHECK(x.st[i] == (i == 5 ? 500 : 202) && x.t[i] == 80 + (uint64_t)i);
        hook_worker_tick(db2, 1);
        mongo_close(db2);
    }

    /* NIT-4: an event over EVENT_MAX_BSON fails alone with 413 and is never sent; the batch around it is unaffected */
    CHECK(hook_batch_config(8, 16u << 20, 100000) == 0);
    hook_worker_tick(db, 1);
    size_t hn = 16u << 20;
    char *huge = malloc(hn + 4);
    CHECK(huge != NULL);
    if (huge) {
        CHECK(ingest_s(db, "s1", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(90);
        memset(huge, 'z', hn);
        rc = ingest(db, huge, hn, &r);
        CHECK(rc != HOOK_PENDING && r.status == 413);
        http_resp_free(&r);
        /* JSON whose raw + parsed copy exceeds the limit: stored raw-only (body_error event_too_large), still accepted */
        size_t jn = 9u << 20;
        huge[0] = '['; huge[1] = '"'; memset(huge + 2, 'a', jn - 4); huge[jn - 2] = '"'; huge[jn - 1] = ']';
        http_req q;
        memset(&q, 0, sizeof q);
        q.method = HTTP_POST; q.path = (str_t){"/hook/x", 7}; q.body = (const uint8_t *)huge; q.body_len = jn;
        q.content_type = (str_t){"application/json", 16}; q.db = db;
        snprintf(q.peer_ip, sizeof q.peer_ip, "127.0.0.1");
        memset(&r, 0, sizeof r);
        CHECK(hook_ingest(&q, &r, (str_t){TOK, sizeof TOK - 1}, NULL) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(91);
        CHECK(ingest_s(db, "s3", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(92);
        d0 = g_ins_docs; c0 = g_ins_cmds;
        atomic_store(&g_max_doc, 0);
        memset(&x, 0, sizeof x);
        hook_batch_flush(db, rec_done, &x);
        CHECK(x.n == 3 && x.st[0] == 202 && x.st[1] == 202 && x.st[2] == 202 && x.t[1] == 91);
        CHECK(g_ins_docs == d0 + 3 && g_max_doc > (long)jn && g_max_doc < (long)(2 * jn));
        free(huge);
    }

    /* leftovers at shutdown are freed (ASan) */
    CHECK(ingest_s(db, "left", &r) == HOOK_PENDING); http_resp_free(&r); hook_batch_bind(60);
    hook_worker_tick(db, 1);
    CHECK(!hook_batch_due(1));
    mongo_close(db);
}

/* ---- part B: net_run over TLS ---- */
static void *w_init(int idx, void *ud) { (void)idx; (void)ud; return mconnect(); }
static void *w_db(void *wctx, void *ud) { (void)ud; return wctx; }
static void w_tick(void *wctx, void *ud, int final) { (void)ud; hook_worker_tick(wctx, final); }
static void w_fini(void *wctx, void *ud) { (void)ud; mongo_close(wctx); }
static net_opts g_no;
static int g_netrc = 1;
static void *net_thread(void *a) { (void)a; g_netrc = net_run(&g_no); return NULL; }

static SSL *tls_dial(SSL_CTX *cctx, int port, int *fdp) {
    for (int tries = 0; tries < 100; tries++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return NULL;
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            SSL *s = SSL_new(cctx);
            if (s && SSL_set_fd(s, fd) == 1 && SSL_connect(s) == 1) { *fdp = fd; return s; }
            SSL_free(s); close(fd); return NULL;
        }
        close(fd);
        usleep(20 * 1000);
    }
    return NULL;
}
/* Reads n HTTP responses; statuses into st[]. Returns how many were complete. */
static int read_resps(SSL *s, int n, int *st) {
    static char b[1 << 20];
    size_t len = 0;
    int got = 0;
    while (got < n) {
        char *h = memmem(b, len, "\r\n\r\n", 4);
        if (h) {
            size_t hl = (size_t)(h - b) + 4;
            int code = 0; long cl = 0;
            if (sscanf(b, "HTTP/1.1 %d", &code) != 1) return got;
            char *c = memmem(b, hl, "Content-Length: ", 16);
            if (c) cl = strtol(c + 16, NULL, 10);
            if (cl < 0 || hl + (size_t)cl > sizeof b) return got;
            if (len >= hl + (size_t)cl) {
                st[got++] = code;
                memmove(b, b + hl + cl, len - hl - (size_t)cl);
                len -= hl + (size_t)cl;
                continue;
            }
        }
        if (len == sizeof b) return got;
        int r = SSL_read(s, b + len, (int)(sizeof b - len));
        if (r <= 0) return got;
        len += (size_t)r;
    }
    return got;
}
static size_t build_reqs(char *out, size_t cap, int n, int fail_every) {
    size_t o = 0;
    for (int i = 0; i < n; i++) {
        char body[32];
        int bl = snprintf(body, sizeof body, "%s-%d", fail_every && i % fail_every == 1 ? "FAIL" : "ok", i);
        int w = snprintf(out + o, cap - o, "POST /hook/%s HTTP/1.1\r\nHost: t\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
                         TOK, bl, body);
        if (w < 0 || (size_t)w >= cap - o) return 0;
        o += (size_t)w;
    }
    return o;
}

/* ---- WebSocket helpers (client frames masked with a zero key: payload unchanged) ---- */
static size_t ws_frame(uint8_t *o, uint8_t op, const char *p, size_t n) {
    o[0] = (uint8_t)(0x80 | op); o[1] = (uint8_t)(0x80 | n);   /* n < 126 here */
    memset(o + 2, 0, 4);
    memcpy(o + 6, p, n);
    return 6 + n;
}
static SSL *ws_dial(SSL_CTX *cctx, int port, int *fdp, uint8_t *rb, size_t *rl) {
    SSL *s = tls_dial(cctx, port, fdp);
    if (!s) return NULL;
    char h[512];
    int hl = snprintf(h, sizeof h, "GET /hook/%s HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", TOKWS);
    *rl = 0;
    if (hl <= 0 || (size_t)hl >= sizeof h || SSL_write(s, h, hl) != hl) goto bad;
    for (;;) {
        uint8_t *e = memmem(rb, *rl, "\r\n\r\n", 4);
        if (e) {
            if (strncmp((char *)rb, "HTTP/1.1 101", 12)) goto bad;
            size_t used = (size_t)(e - rb) + 4;
            memmove(rb, rb + used, *rl - used);
            *rl -= used;
            return s;
        }
        if (*rl >= 4096) goto bad;
        int r = SSL_read(s, rb + *rl, (int)(4096 - *rl));
        if (r <= 0) goto bad;
        *rl += (size_t)r;
    }
bad:
    SSL_free(s); close(*fdp);
    return NULL;
}
/* Reads one unmasked server frame; returns its opcode (payload into pl/pn) or -1. */
static int ws_read(SSL *s, uint8_t *rb, size_t *rl, char *pl, size_t *pn) {
    for (;;) {
        if (*rl >= 2) {
            size_t len = rb[1] & 0x7f, hl = 2;
            if (len == 126) { if (*rl < 4) goto more; len = (size_t)rb[2] << 8 | rb[3]; hl = 4; }
            else if (len == 127 || rb[1] & 0x80) return -1;
            if (len >= 4096) return -1;
            if (*rl >= hl + len) {
                int op = rb[0] & 0x0f;
                memcpy(pl, rb + hl, len); pl[len] = 0; *pn = len;
                memmove(rb, rb + hl + len, *rl - hl - len);
                *rl -= hl + len;
                return op;
            }
        }
    more:
        if (*rl >= 8192) return -1;
        int r = SSL_read(s, rb + *rl, (int)(8192 - *rl));
        if (r <= 0) return -1;
        *rl += (size_t)r;
    }
}

static void part_b(void) {
    char dir[] = "/tmp/ingest_batch_test.XXXXXX", cmd[1024], crt[128], key[128];
    if (!mkdtemp(dir)) { CHECK(0); return; }
    snprintf(crt, sizeof crt, "%s/c.pem", dir);
    snprintf(key, sizeof key, "%s/k.pem", dir);
    snprintf(cmd, sizeof cmd, "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost "
             "-keyout %s -out %s >/dev/null 2>&1 && chmod 600 %s", key, crt, key);
    if (system(cmd) != 0) { fprintf(stderr, "SKIP part B: openssl CLI unavailable\n"); rmdir(dir); return; }
    SSL_CTX *sctx = NULL;
    int rc = tls_ctx_new(crt, key, &sctx);
    unlink(crt); unlink(key); rmdir(dir);
    CHECK(rc == 0);
    if (rc) return;

    int pfd = socket(AF_INET, SOCK_STREAM, 0), port = 0;
    struct sockaddr_in a = {.sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof a;
    if (pfd >= 0 && !bind(pfd, (struct sockaddr *)&a, sizeof a) && !getsockname(pfd, (struct sockaddr *)&a, &al)) port = ntohs(a.sin_port);
    if (pfd >= 0) close(pfd);
    CHECK(port > 0);

    hook_register();
    CHECK(hook_batch_config(256, 4194304, 100000) == 0);
    g_no = (net_opts){.port = port, .addr = "127.0.0.1", .workers = 1, .max_body = 1 << 20, .ctx = sctx,
                      .ws_idle_secs = 30, .worker_init = w_init, .worker_db = w_db, .worker_tick = w_tick, .worker_fini = w_fini};
    pthread_t nt;
    if (pthread_create(&nt, NULL, net_thread, NULL)) { CHECK(0); SSL_CTX_free(sctx); return; }
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    CHECK(cctx != NULL);
    int fd = -1;
    SSL *s = cctx ? tls_dial(cctx, port, &fd) : NULL;
    CHECK(s != NULL);
    if (s) {
        /* I2/I3/I8: 40 pipelined requests in one write, every third fails; replies come back in request order */
        static char req[1 << 16];
        size_t n = build_reqs(req, sizeof req, 40, 3);
        int d0 = g_ins_docs, st[40];
        atomic_store(&g_max_batch, 0);
        CHECK(n && SSL_write(s, req, (int)n) == (int)n);
        int got = read_resps(s, 40, st);
        CHECK(got == 40);
        int bad = 0;
        for (int i = 0; i < got; i++) bad += st[i] != (i % 3 == 1 ? 500 : 202);
        CHECK(bad == 0);
        CHECK(g_ins_docs == d0 + 27);
        CHECK(g_max_batch >= 2 && g_max_batch <= 16);   /* batched, and ≤ DRIVE_MAX_REQS pending per conn */
        SSL_free(s); close(fd);

        /* I7: the client vanishes (RST) with requests in the batch; inserts still happen, the worker survives */
        atomic_store(&g_delay_ms, 200);
        d0 = g_ins_docs;
        s = tls_dial(cctx, port, &fd);
        CHECK(s != NULL);
        if (s) {
            n = build_reqs(req, sizeof req, 10, 0);
            CHECK(SSL_write(s, req, (int)n) == (int)n);
            usleep(50 * 1000);
            struct linger lg = {1, 0};
            (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            SSL_free(s); close(fd);
        }
        for (int i = 0; i < 100 && g_ins_docs < d0 + 10; i++) usleep(20 * 1000);
        CHECK(g_ins_docs == d0 + 10);
        atomic_store(&g_delay_ms, 0);
        /* SHOULD-2: WS_PENDING ordering — text, ping, text (fails), text, close in one write; replies in frame order */
        static uint8_t wb[8192], fr[512];
        static char pl[4096];
        size_t wl = 0, pn = 0, fl = 0;
        s = ws_dial(cctx, port, &fd, wb, &wl);
        CHECK(s != NULL);
        if (s) {
            d0 = g_ins_docs;
            fl += ws_frame(fr + fl, 1, "a1", 2);
            fl += ws_frame(fr + fl, 9, "p", 1);
            fl += ws_frame(fr + fl, 1, "FAIL2", 5);
            fl += ws_frame(fr + fl, 1, "a3", 2);
            fl += ws_frame(fr + fl, 8, "\x03\xe8", 2);
            CHECK(SSL_write(s, fr, (int)fl) == (int)fl);
            CHECK(ws_read(s, wb, &wl, pl, &pn) == 1 && strstr(pl, "accepted"));
            CHECK(ws_read(s, wb, &wl, pl, &pn) == 10 && pn == 1 && pl[0] == 'p');
            CHECK(ws_read(s, wb, &wl, pl, &pn) == 1 && !strstr(pl, "accepted") && strstr(pl, "error"));
            CHECK(ws_read(s, wb, &wl, pl, &pn) == 1 && strstr(pl, "accepted"));
            CHECK(ws_read(s, wb, &wl, pl, &pn) == 8 && pn == 2 && (uint8_t)pl[0] == 0x03 && (uint8_t)pl[1] == 0xe8);
            CHECK(g_ins_docs == d0 + 2);
            SSL_free(s); close(fd);
        }
        /* SHOULD-2: WS close (RST) while frames are pending: the inserts still happen (I7) */
        atomic_store(&g_delay_ms, 200);
        d0 = g_ins_docs;
        s = ws_dial(cctx, port, &fd, wb, &wl);
        CHECK(s != NULL);
        if (s) {
            fl = 0;
            for (int i = 0; i < 5; i++) fl += ws_frame(fr + fl, 1, "pend", 4);
            CHECK(SSL_write(s, fr, (int)fl) == (int)fl);
            usleep(50 * 1000);
            struct linger lg = {1, 0};
            (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            SSL_free(s); close(fd);
        }
        for (int i = 0; i < 100 && g_ins_docs < d0 + 5; i++) usleep(20 * 1000);
        CHECK(g_ins_docs == d0 + 5);
        atomic_store(&g_delay_ms, 0);
        /* the slot is reused by a fresh conn, which gets only its own replies */
        s = tls_dial(cctx, port, &fd);
        CHECK(s != NULL);
        if (s) {
            n = build_reqs(req, sizeof req, 3, 2);
            CHECK(SSL_write(s, req, (int)n) == (int)n);
            CHECK(read_resps(s, 3, st) == 3 && st[0] == 202 && st[1] == 500 && st[2] == 202);
            SSL_free(s); close(fd);
        }
    }
    SSL_CTX_free(cctx);
    net_stop();
    pthread_join(nt, NULL);
    CHECK(g_netrc == 0);
    SSL_CTX_free(sctx);
}

int main(void) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (g_lfd < 0 || bind(g_lfd, (struct sockaddr *)&a, sizeof a) || listen(g_lfd, 16)) { perror("bind"); return 1; }
    socklen_t al = sizeof a;
    if (getsockname(g_lfd, (struct sockaddr *)&a, &al)) { perror("getsockname"); return 1; }
    g_port = ntohs(a.sin_port);
    pthread_t at;
    if (pthread_create(&at, NULL, macceptor, NULL)) return 1;
    pthread_detach(at);
    part_a();
    part_b();
    if (fails) { fprintf(stderr, "ingest_batch_test: %d FAILED\n", fails); return 1; }
    printf("ingest_batch_test: all passed\n");
    return 0;
}
