/* hit_alert_test.c — M13 D60/D62: an event stored on an alert_on_hit webhook writes one hit alert (after the event
 * insert, I6), with the webhook's email fields; the per-webhook flood guard caps them without touching the 202.
 * A fake mongod (as in ingest_batch_test) answers find by token and records every "alerts" insert.
 * No scan threads: scan_submit runs inline and writes through dbpool. */
#include "dbpool.h"
#include "mongo.h"
#include "../server/src/http.h"
#include "../server/src/hook.h"
#include "../server/src/scan.h"
#include "../server/src/api.h"
#include "auth.h"
#include "../server/src/router.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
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

static int g_lfd, g_port;
/* One webhook per token: a = alert + email to soc@, b = no alert_on_hit, c = alert without email, f/u = flood */
#define NWH 5
static const char *const TOKS[NWH] = {
    "hitAlertTestTokenA_0123456789abcdefghijklmn", "hitAlertTestTokenB_0123456789abcdefghijklmn",
    "hitAlertTestTokenC_0123456789abcdefghijklmn", "hitAlertTestTokenF_0123456789abcdefghijklmn",
    "hitAlertTestTokenU_0123456789abcdefghijklmn" };
static const int ALERT[NWH] = { 1, 0, 1, 1, 1 }, EMAIL[NWH] = { 1, 1, 0, 0, 0 };
static uint8_t woid(int i, int k) { return (uint8_t)(k == 11 ? 0xa0 + i : k + 1); }

#define MAXA 256
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t *g_alert[MAXA];
static size_t g_alert_n[MAXA];
static const uint8_t EMAIL_AID[12] = { 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb };
static int g_nalert, g_nev_ok;
static uint8_t g_last_ev[12];

static int rd_full(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n) { ssize_t r = recv(fd, b, n, 0); if (r <= 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}
static int wr_full(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL); if (w <= 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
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

#define MAXD 1024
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
        bson_append_bool(&d, "isWritablePrimary", 1);
        bson_append_int32(&d, "maxWireVersion", 17);
        bson_append_int32(&d, "maxMessageSizeBytes", 48000000);
        bson_append_double(&d, "ok", 1.0);
    } else if (!strcmp(name, "find")) {
        bson_iter ft; str_t fs = {"", 0};
        bson_iter fc; str_t fcoll = {"", 0};
        const uint8_t *fid = NULL;
        int alerts = bson_iter_init(&fc, cmd, cl) == 0 && bson_iter_next(&fc) == 1 && bson_iter_utf8(&fc, &fcoll) == 0 &&
                     str_eq(fcoll, "alerts") && bson_find(cmd, cl, "filter._id", &ft) == 1 && bson_iter_oid(&ft, &fid) == 0;
        int w = -1;
        if (bson_find(cmd, cl, "filter.token", &ft) == 1 && bson_iter_utf8(&ft, &fs) == 0)
            for (int i = 0; i < NWH; i++) if (fs.n == strlen(TOKS[i]) && !memcmp(fs.p, TOKS[i], fs.n)) w = i;
        bson_append_doc_begin(&d, "cursor");
        bson_append_array_begin(&d, "firstBatch");
        if (alerts && !memcmp(fid, EMAIL_AID, 12)) {   /* D66: a closed rule alert with every email_* field */
            uint8_t r[12], e[12], wv[12];
            memset(r, 0x11, 12); memset(e, 0x22, 12); memset(wv, 0x33, 12);
            bson_append_doc_begin(&d, "0");
            bson_append_oid(&d, "_id", EMAIL_AID);
            bson_append_cstr(&d, "kind", "rule");
            bson_append_oid(&d, "rule_id", r);
            bson_append_cstr(&d, "rule_name", "R1");
            bson_append_cstr(&d, "mode", "basic");
            bson_append_oid(&d, "event_id", e);
            bson_append_oid(&d, "webhook_id", wv);
            bson_append_cstr(&d, "category", "c");
            bson_append_datetime(&d, "matched_at", 1000);
            bson_append_bool(&d, "notify", 1);
            bson_append_cstr(&d, "status", "closed");
            bson_append_cstr(&d, "email_state", "failed");
            bson_append_datetime(&d, "email_at", 1765813168123LL);
            bson_append_int32(&d, "email_attempts", 3);
            bson_append_cstr(&d, "email_err", "RCPT TO: 554");
            bson_append_doc_begin(&d, "closure");
            bson_append_cstr(&d, "disposition", "benign");
            bson_append_datetime(&d, "closed_at", 2000);
            bson_append_doc_end(&d);
            bson_append_doc_end(&d);
        } else if (alerts) {
            pthread_mutex_lock(&g_mu);
            for (int k = 0; k < g_nalert; k++) {
                bson_iter ai; const uint8_t *ao;
                if (bson_find(g_alert[k], g_alert_n[k], "_id", &ai) == 1 && bson_iter_oid(&ai, &ao) == 0 && !memcmp(ao, fid, 12)) {
                    bson_append_raw_doc(&d, "0", BSON_T_DOC, g_alert[k], g_alert_n[k]);
                    break;
                }
            }
            pthread_mutex_unlock(&g_mu);
        } else
        if (w >= 0) {
            uint8_t o[12];
            for (int k = 0; k < 12; k++) o[k] = woid(w, k);
            bson_append_doc_begin(&d, "0");
            bson_append_oid(&d, "_id", o);
            bson_append_cstr(&d, "token", TOKS[w]);
            bson_append_cstr(&d, "category", "hitcat");
            bson_append_bool(&d, "alert_on_hit", ALERT[w]);
            bson_append_bool(&d, "email_on_alert", EMAIL[w]);
            if (w == 0) bson_append_cstr(&d, "email_to", "soc@example.com");
            bson_append_doc_end(&d);
        }
        bson_append_array_end(&d);
        bson_append_int64(&d, "id", 0);
        bson_append_cstr(&d, "ns", "t.webhooks");
        bson_append_doc_end(&d);
        bson_append_double(&d, "ok", 1.0);
    } else if (!strcmp(name, "insert")) {
        str_t coll = {"", 0};
        (void)bson_iter_utf8(&it, &coll);
        int alerts = str_eq(coll, "alerts"), ok = 0, ne = 0;
        pthread_mutex_lock(&g_mu);
        for (int i = 0; i < nd; i++) {
            if (alerts) {
                if (g_nalert < MAXA && (g_alert[g_nalert] = malloc(dl[i]))) {
                    memcpy(g_alert[g_nalert], dp[i], dl[i]);
                    g_alert_n[g_nalert++] = dl[i];
                }
                ok++;
            } else if (!memmem(dp[i], dl[i], "FAIL", 4)) {
                bson_iter e; const uint8_t *eo;
                if (bson_find(dp[i], dl[i], "_id", &e) == 1 && bson_iter_oid(&e, &eo) == 0) memcpy(g_last_ev, eo, 12);
                g_nev_ok++;
                ok++;
            }
        }
        pthread_mutex_unlock(&g_mu);
        bson_append_int32(&d, "n", ok);
        if (ok < nd) {
            bson_append_array_begin(&d, "writeErrors");
            for (int i = 0; i < nd; i++) {
                if (alerts || !memmem(dp[i], dl[i], "FAIL", 4)) continue;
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
    } else if (!strcmp(name, "update")) {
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

static int nalerts(void) { pthread_mutex_lock(&g_mu); int n = g_nalert; pthread_mutex_unlock(&g_mu); return n; }
static int nev(void) { pthread_mutex_lock(&g_mu); int n = g_nev_ok; pthread_mutex_unlock(&g_mu); return n; }

static int ingest(mongo_conn *db, int w, const char *body, http_resp *resp) {
    http_req q;
    memset(&q, 0, sizeof q);
    q.method = HTTP_POST;
    q.path = (str_t){"/hook/x", 7};
    q.body = (const uint8_t *)body; q.body_len = strlen(body);
    q.content_type = (str_t){"text/plain", 10};
    snprintf(q.peer_ip, sizeof q.peer_ip, "127.0.0.1");
    q.db = db;
    memset(resp, 0, sizeof *resp);
    return hook_ingest(&q, resp, (str_t){TOKS[w], strlen(TOKS[w])}, NULL);
}
/* 202 inline; 1 = ok */
static int ingest_202(mongo_conn *db, int w, const char *body) {
    http_resp r;
    int rc = ingest(db, w, body, &r);
    int ok = rc != HOOK_PENDING && r.status == 202;
    http_resp_free(&r);
    return ok;
}
static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
/* Start of a fresh monotonic second, with >= 700 ms of it left. */
static void fresh_second(void) {
    while (mono_ms() % 1000 > 300) usleep(5000);
}

typedef struct { int n; int st[64]; } rec;
static void rec_done(void *ctx, uint64_t ticket, http_resp *r) {
    (void)ticket;
    rec *x = ctx;
    if (x->n < 64) x->st[x->n] = r->status;
    x->n++;
}

static int field_utf8(const uint8_t *d, size_t n, const char *k, const char *want) {
    bson_iter it; str_t s;
    return bson_find(d, n, k, &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, want);
}

static char g_cookie[256];
static http_resp g_resp;
static int get_db(mongo_conn *db, const char *path) {
    http_req r;
    memset(&r, 0, sizeof r);
    r.method = HTTP_GET;
    r.path = (str_t){ path, strlen(path) };
    r.query = (str_t){ "", 0 };
    r.body = (const uint8_t *)"";
    r.cookie = (str_t){ g_cookie, strlen(g_cookie) };
    r.db = db;
    http_resp_free(&g_resp);
    memset(&g_resp, 0, sizeof g_resp);
    if (router_dispatch(&r, &g_resp) != 0) return -1;
    return g_resp.status;
}
static int body_has(const char *s) { return g_resp.body.len && memmem(g_resp.body.p, g_resp.body.len, s, strlen(s)) != NULL; }

static void run(void) {
    mongo_cfg cfg = {.host = "127.0.0.1", .port = g_port, .db = "t", .timeout_ms = 2000};
    mongo_conn *db = NULL;
    CHECK(mongo_connect(&cfg, &db) == 0 && db);
    if (!db) return;
    CHECK(dbpool_init(&cfg, 2) == 0);
    CHECK(hook_batch_config(1, 65536, 0) == 0);   /* inline insert_one + immediate 202 */

    /* config */
    CHECK(hook_alert_config(-1) == -EINVAL);
    CHECK(hook_alert_config(0) == 0);

    /* D60: one hit alert, after the event is stored, with its _id and the webhook's email fields (D62) */
    int a0 = nalerts(), e0 = nev();
    CHECK(ingest_202(db, 0, "hello hit"));
    CHECK(nev() == e0 + 1 && nalerts() == a0 + 1);
    if (nalerts() == a0 + 1) {
        const uint8_t *d = g_alert[a0];
        size_t n = g_alert_n[a0];
        bson_iter it; const uint8_t *o; int b; int64_t t;
        CHECK(field_utf8(d, n, "kind", "hit"));
        CHECK(bson_find(d, n, "rule_id", &it) == 1 && it.type == BSON_T_NULL);
        CHECK(field_utf8(d, n, "rule_name", "Endpoint hit"));
        CHECK(field_utf8(d, n, "mode", "hit"));
        CHECK(field_utf8(d, n, "category", "hitcat"));
        CHECK(field_utf8(d, n, "status", "open"));
        CHECK(bson_find(d, n, "notify", &it) == 1 && bson_iter_bool(&it, &b) == 0 && b == 1);
        CHECK(bson_find(d, n, "matched_at", &it) == 1 && bson_iter_datetime(&it, &t) == 0 && t > 1700000000000LL);
        CHECK(bson_find(d, n, "event_id", &it) == 1 && bson_iter_oid(&it, &o) == 0 && !memcmp(o, g_last_ev, 12));
        CHECK(bson_find(d, n, "webhook_id", &it) == 1 && bson_iter_oid(&it, &o) == 0 && o[11] == 0xa0 && o[0] == 1);
        CHECK(bson_find(d, n, "_id", &it) == 1 && it.type == BSON_T_OID);
        CHECK(field_utf8(d, n, "email_state", "pending"));
        CHECK(field_utf8(d, n, "email_to", "soc@example.com"));
    }
    /* I6: a failed event insert → 500 and no alert */
    a0 = nalerts();
    { http_resp r; CHECK(ingest(db, 0, "FAIL insert", &r) != HOOK_PENDING && r.status == 500); http_resp_free(&r); }
    CHECK(nalerts() == a0);
    /* alert_on_hit false → the event is stored, no alert (its email_on_alert is irrelevant) */
    e0 = nev();
    CHECK(ingest_202(db, 1, "no alert"));
    CHECK(nev() == e0 + 1 && nalerts() == a0);
    /* D66 GET /api/alerts/{id} against the fake mongod: same shape as a list item */
    {
        CHECK(auth_init("0123456789abcdef0123456789abcdef-admin") == 0);
        buf_t sc = { 0 };
        CHECK(auth_login_at((str_t){ "0123456789abcdef0123456789abcdef-admin", 38 }, &sc, (int64_t)time(NULL), 0) == 0);
        const char *semi = sc.len ? memchr(sc.p, ';', sc.len) : NULL;
        size_t cn = semi ? (size_t)((const uint8_t *)semi - sc.p) : 0;
        if (cn >= sizeof g_cookie) cn = 0;
        CHECK(cn > 0);
        memcpy(g_cookie, sc.p, cn);
        buf_free(&sc);
        api_register();
        char path[64], hx[25];
        bson_oid_to_hex(EMAIL_AID, hx);
        (void)snprintf(path, sizeof path, "/api/alerts/%s", hx);
        static const char WANT[] = "{\"id\":\"e0e1e2e3e4e5e6e7e8e9eaeb\",\"kind\":\"rule\",\"rule_id\":\"111111111111111111111111\","
            "\"rule_name\":\"R1\",\"mode\":\"basic\",\"event_id\":\"222222222222222222222222\",\"webhook_id\":\"333333333333333333333333\","
            "\"category\":\"c\",\"matched_at\":1000,\"notify\":true,\"status\":\"closed\",\"email_state\":\"failed\","
            "\"email_at\":\"2025-12-15T15:39:28.123Z\",\"email_attempts\":3,\"email_err\":\"RCPT TO: 554\","
            "\"closure\":{\"disposition\":\"benign\",\"closed_at\":2000}}";
        CHECK(get_db(db, path) == 200 && g_resp.body.len == sizeof WANT - 1 && !memcmp(g_resp.body.p, WANT, sizeof WANT - 1));
        if (nalerts() > 0) {   /* a recorded hit alert: rule_id null, email_state pending, no email_at yet */
            bson_iter it; const uint8_t *o;
            CHECK(bson_find(g_alert[0], g_alert_n[0], "_id", &it) == 1 && bson_iter_oid(&it, &o) == 0);
            bson_oid_to_hex(o, hx);
            (void)snprintf(path, sizeof path, "/api/alerts/%s", hx);
            CHECK(get_db(db, path) == 200 && body_has("\"kind\":\"hit\",\"rule_id\":null") && body_has("\"status\":\"open\"") &&
                  !body_has("email_at") && !body_has("closure"));
        }
        CHECK(get_db(db, "/api/alerts/ffffffffffffffffffffffff") == 404);
        CHECK(get_db(db, "/api/alerts/xyz") == 400);
        CHECK(get_db(db, "/api/alerts/groups") != 400);   /* exact route, not the {id} prefix */
        http_resp_free(&g_resp);
    }
    /* alert without email: no email_state / email_to */
    CHECK(ingest_202(db, 2, "no email"));
    CHECK(nalerts() == a0 + 1);
    if (nalerts() == a0 + 1) {
        bson_iter it;
        CHECK(field_utf8(g_alert[a0], g_alert_n[a0], "kind", "hit"));
        CHECK(bson_find(g_alert[a0], g_alert_n[a0], "email_state", &it) == 0);
        CHECK(bson_find(g_alert[a0], g_alert_n[a0], "email_to", &it) == 0);
    }

    /* flood guard: 3/s per webhook; every event still stored and acked 202 */
    CHECK(hook_alert_config(3) == 0);
    fresh_second();
    a0 = nalerts(); e0 = nev();
    int all = 1;
    for (int i = 0; i < 10; i++) all &= ingest_202(db, 3, "flood");
    CHECK(all && nev() == e0 + 10);
    CHECK(nalerts() == a0 + 3);
    /* another webhook has its own budget */
    a0 = nalerts();
    CHECK(ingest_202(db, 2, "other"));
    CHECK(nalerts() == a0 + 1);
    /* the next second refills it */
    { int64_t s0 = mono_ms() / 1000; while (mono_ms() / 1000 == s0) usleep(5000); }
    fresh_second();
    a0 = nalerts();
    for (int i = 0; i < 5; i++) CHECK(ingest_202(db, 3, "flood again"));
    CHECK(nalerts() == a0 + 3);
    /* 0 = unlimited */
    CHECK(hook_alert_config(0) == 0);
    a0 = nalerts();
    for (int i = 0; i < 20; i++) CHECK(ingest_202(db, 4, "unlimited"));
    CHECK(nalerts() == a0 + 20);

    /* batched path (M12): hit alerts only for the docs the batch insert stored */
    CHECK(hook_batch_config(8, 4194304, 100000) == 0);
    hook_worker_tick(db, 1);
    a0 = nalerts(); e0 = nev();
    const char *bodies[4] = { "b0", "FAIL b1", "b2", "FAIL b3" };
    for (int i = 0; i < 4; i++) {
        http_resp r;
        CHECK(ingest(db, 0, bodies[i], &r) == HOOK_PENDING);
        http_resp_free(&r);
        hook_batch_bind((uint64_t)i + 1);
    }
    CHECK(nalerts() == a0);   /* nothing before the flush (I1/I6) */
    rec x;
    memset(&x, 0, sizeof x);
    hook_batch_flush(db, rec_done, &x);
    CHECK(x.n == 4 && x.st[0] == 202 && x.st[1] == 500 && x.st[2] == 202 && x.st[3] == 500);
    CHECK(nev() == e0 + 2 && nalerts() == a0 + 2);
    for (int i = a0; i < nalerts(); i++) CHECK(field_utf8(g_alert[i], g_alert_n[i], "email_state", "pending"));
    hook_worker_tick(db, 1);

    CHECK(hook_alert_config(100) == 0);
    mongo_close(db);
    dbpool_fini();
}

int main(void) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
    {   /* log-safe short id = the counter (last 3 bytes), never the timestamp prefix */
        const uint8_t o1[12] = {0x65, 0x11, 0x22, 0x33, 1, 2, 3, 4, 5, 0xa0, 0xb1, 0xc2};
        const uint8_t o2[12] = {0x66, 0x99, 0x22, 0x33, 9, 9, 9, 9, 9, 0xa0, 0xb1, 0xc2};
        char s1[8], s2[7];
        memset(s1, 'x', sizeof s1);
        oid_short(o1, s1);
        oid_short(o2, s2);
        CHECK(strcmp(s1, "a0b1c2") == 0 && s1[7] == 'x');
        CHECK(strcmp(s1, s2) == 0);
    }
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
    run();
    for (int i = 0; i < g_nalert; i++) free(g_alert[i]);
    if (fails) { fprintf(stderr, "hit_alert_test: %d FAILED\n", fails); return 1; }
    printf("hit_alert_test: all passed\n");
    return 0;
}
