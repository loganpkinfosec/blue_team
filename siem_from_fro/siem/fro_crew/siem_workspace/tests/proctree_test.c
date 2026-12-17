/* proctree_test.c — M15 D69 (crew-2): GET /api/proctree query builders (exact BSON) and a live part against Mongo
 * (test-only collection proctree_m15t_<pid>, dropped afterwards; SKIP if Mongo or deploy/siemd.conf is unavailable).
 * Uses the real schema registry on web/schemas (the test runs from the workspace root). */
#include "proctree.h"
#include "schema.h"
#include "bson.h"
#include "json.h"
#include "jsonbson.h"
#include "mongo.h"
#include "dbpool.h"
#include "http.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int g_run, g_fail;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static char *to_json(bson_t *d) {
    buf_t b = { 0 };
    if (bson_to_json(&b, d->b.p, d->b.len) != 0 || buf_append_byte(&b, 0) != 0) { buf_free(&b); return strdup("<err>"); }
    return (char *)b.p;
}
static int json_is(bson_t *d, const char *want) {
    char *j = to_json(d);
    int ok = !strcmp(j, want);
    if (!ok) fprintf(stderr, "  got:  %s\n  want: %s\n", j, want);
    free(j);
    return ok;
}

/* ---------------- builders ---------------- */
static void test_builders(void) {
    char p[PT_PATH_MAX];
    CHECK(pt_body_path(p, "tree", "uuid") == 0 && !strcmp(p, "body.tree.uuid"));
    CHECK(pt_body_path(p, "seq", NULL) == 0 && !strcmp(p, "body.seq"));
    CHECK(pt_body_path(p, "$where", NULL) == -EINVAL);
    CHECK(pt_body_path(p, "a.$gt", NULL) == -EINVAL);
    CHECK(pt_body_path(p, "a..b", NULL) == -EINVAL);
    CHECK(pt_body_path(p, "", NULL) == -EINVAL);
    CHECK(pt_body_path(p, "tree", "") == -EINVAL);
    char big[PT_PATH_MAX + 4]; memset(big, 'a', sizeof big - 1); big[sizeof big - 1] = 0;
    CHECK(pt_body_path(p, big, NULL) == -EINVAL);

    pt_scope sc; memset(&sc, 0, sizeof sc);
    CHECK(bson_oid_from_hex("0123456789abcdef01234567", 24, sc.webhook) == 0);
    /* host value: take it from a real BSON doc so the raw-value path is exercised */
    bson_t hd; bson_init(&hd); bson_append_cstr(&hd, "h", "web-1"); bson_append_int32(&hd, "s", 7); bson_append_int64(&hd, "t", 9);
    CHECK(bson_finish(&hd) == 0);
    bson_iter it; pt_val hv, sv[2];
    CHECK(bson_find(hd.b.p, hd.b.len, "h", &it) == 1 && pt_val_from_iter(&it, &hv) == 0);
    CHECK(bson_find(hd.b.p, hd.b.len, "s", &it) == 1 && pt_val_from_iter(&it, &sv[0]) == 0);
    CHECK(bson_find(hd.b.p, hd.b.len, "t", &it) == 1 && pt_val_from_iter(&it, &sv[1]) == 0);
    CHECK(!pt_val_eq(&sv[0], &sv[1]));   /* int32 7 vs int64 9: different */

    bson_t f; bson_init(&f);
    CHECK(pt_build_parts(&f, &sc, "body.seq", sv, 2, 1000, 2000) == 0);
    CHECK(json_is(&f, "{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"},\"category\":\"endpoint\","
                      "\"body.seq\":{\"$in\":[7,9]},\"received_at\":{\"$gte\":{\"$date\":1000},\"$lte\":{\"$date\":2000}}}"));
    bson_free(&f);

    sc.has_host = 1; snprintf(sc.host_path, sizeof sc.host_path, "body.host"); sc.host = hv;
    bson_init(&f);
    CHECK(pt_build_parts(&f, &sc, "body.seq", sv, 1, -5, 5) == 0);
    CHECK(json_is(&f, "{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"},\"category\":\"endpoint\","
                      "\"body.host\":{\"$eq\":\"web-1\",\"$type\":\"string\",\"$not\":{\"$type\":\"array\"}},"
                      "\"body.seq\":{\"$in\":[7]},\"received_at\":{\"$gte\":{\"$date\":-5},\"$lte\":{\"$date\":5}}}"));
    bson_free(&f);

    const char *keys[] = { "u-1", "u\"2" };
    bson_init(&f);
    CHECK(pt_build_keys(&f, &sc, "body.tree.uuid", keys, 2) == 0);
    CHECK(json_is(&f, "{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"},\"category\":\"endpoint\","
                      "\"body.host\":{\"$eq\":\"web-1\",\"$type\":\"string\",\"$not\":{\"$type\":\"array\"}},"
                      "\"body.tree.uuid\":{\"$in\":[\"u-1\",\"u\\\"2\"]}}"));
    bson_free(&f);
    /* siblings: $elemMatch parent key at depth 0 (parent's own exec) or 1 (its direct children) */
    bson_init(&f);
    CHECK(pt_build_siblings(&f, &sc, "body.tree", "uuid", "depth", "u-P") == 0);
    CHECK(json_is(&f, "{\"webhook_id\":{\"$oid\":\"0123456789abcdef01234567\"},\"category\":\"endpoint\","
                      "\"body.host\":{\"$eq\":\"web-1\",\"$type\":\"string\",\"$not\":{\"$type\":\"array\"}},"
                      "\"body.tree\":{\"$elemMatch\":{\"uuid\":\"u-P\",\"depth\":{\"$in\":[0,1]}}}}"));
    bson_free(&f);
    bson_init(&f); CHECK(pt_build_siblings(&f, &sc, "body.tree", "uuid", "$where", "u-P") == -EINVAL); bson_free(&f);
    bson_init(&f); CHECK(pt_build_siblings(&f, &sc, "body.tree", "uuid", "depth", NULL) == -EINVAL); bson_free(&f);

    bson_init(&f); CHECK(pt_build_keys(&f, &sc, "body.uuid", keys, 0) == -EINVAL); bson_free(&f);          /* empty $in */
    bson_init(&f); CHECK(pt_build_keys(&f, &sc, "body.uuid", keys, PT_IN_CHUNK + 1) == -EINVAL); bson_free(&f);
    bson_init(&f); CHECK(pt_build_parts(&f, &sc, "body.seq", sv, 0, 0, 0) == -EINVAL); bson_free(&f);

    bson_init(&f);
    CHECK(pt_build_projection(&f) == 0);
    CHECK(json_is(&f, "{\"_id\":1,\"received_at\":1,\"webhook_id\":1,\"category\":1,\"body\":1}"));
    bson_free(&f);
    bson_free(&hd);

    CHECK(proctree_set_limits(0, 1, 1, 1) == -EINVAL);
    CHECK(proctree_set_limits(1, -1, 1, 1) == -EINVAL);
    CHECK(proctree_set_limits(1, 1, 1, 86401) == -EINVAL);
    CHECK(proctree_set_limits(2000, 50, 200, 600) == 0);
}

/* ---------------- live ---------------- */
static char mhost[256] = "127.0.0.1", muser[128], mpass[256], mauthdb[64] = "admin", mdb[64] = "siem";
static int mport = 27017;
static int load_conf(void) {   /* same reader as notify_test.c; never prints the password */
    const char *path = getenv("SIEM_CONF"); if (!path) path = "deploy/siemd.conf";
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *eq = strchr(line, '='); if (line[0] == '#' || !eq) continue;
        *eq = 0; const char *k = line, *v = eq + 1;
        if (!strcmp(k, "mongo_host")) snprintf(mhost, sizeof mhost, "%s", v);
        else if (!strcmp(k, "mongo_port")) mport = atoi(v);
        else if (!strcmp(k, "mongo_user")) snprintf(muser, sizeof muser, "%s", v);
        else if (!strcmp(k, "mongo_pass")) snprintf(mpass, sizeof mpass, "%s", v);
        else if (!strcmp(k, "mongo_authdb")) snprintf(mauthdb, sizeof mauthdb, "%s", v);
        else if (!strcmp(k, "mongo_db")) snprintf(mdb, sizeof mdb, "%s", v);
    }
    explicit_bzero(line, sizeof line);
    fclose(f);
    return muser[0] && mpass[0] ? 0 : -1;
}

static char COLL[64];
static uint8_t W1[12], W2[12];
static int64_t T0;

/* Inserts {_id, webhook_id, category, received_at, body:<json>}; body NULL = no body. 0 ok. */
static int ins(mongo_conn *c, const uint8_t wh[12], const char *cat, int64_t at, const char *body, uint8_t id[12]) {
    bson_t d; bson_init(&d);
    uint8_t oid[12];
    if (bson_oid_generate(oid)) return -1;
    bson_append_oid(&d, "_id", oid);
    bson_append_oid(&d, "webhook_id", wh);
    bson_append_cstr(&d, "category", cat);
    bson_append_datetime(&d, "received_at", at);
    json_doc *jd = NULL;
    int rc = 0;
    if (body) {
        if ((rc = json_parse(body, strlen(body), &jd)) == 0) {
            size_t sk = 0;
            rc = json_to_bson_append(&d, "body", json_root(jd), &sk);
        }
        json_free(jd);
    }
    if (!rc) rc = bson_finish(&d);
    if (!rc) rc = mongo_insert_one(c, COLL, &d);
    bson_free(&d);
    if (id) memcpy(id, oid, 12);
    if (rc) fprintf(stderr, "ins failed rc=%d: %.60s\n", rc, body ? body : "-");
    return rc;
}

/* exec part 0 with a tree of keys (self first), and part 1 (uuid + started). */
static int exec2(mongo_conn *c, const uint8_t wh[12], const char *host, int seq, int64_t at, const char *tag,
                 const char *const *chain, int nchain, uint8_t id0[12], uint8_t id1[12]) {
    char b[2048], tr[1024] = "";
    size_t o = 0;
    for (int i = 0; i < nchain; i++)
        o += (size_t)snprintf(tr + o, sizeof tr - o, "%s{\"depth\":%d,\"pid\":%d,\"uuid\":\"%s\",\"comm\":\"c%d\"}", i ? "," : "", i, 100 + i, chain[i], i);
    char hs[64] = "";
    if (host) snprintf(hs, sizeof hs, ",\"host\":\"%s\"", host);
    snprintf(b, sizeof b, "{\"event\":\"execve\",\"seq\":%d,\"part\":0%s,\"uuid\":\"%s\",\"ts_ns\":1,\"tag\":\"%s_0\",\"tree\":[%s]}",
             seq, hs, chain[0], tag, tr);
    if (ins(c, wh, "endpoint", at, b, id0)) return -1;
    snprintf(b, sizeof b, "{\"event\":\"execve\",\"seq\":%d,\"part\":1%s,\"uuid\":\"%s\",\"started\":true,\"tag\":\"%s_1\"}",
             seq, hs, chain[0], tag);
    return ins(c, wh, "endpoint", at + 1, b, id1);
}

static int act(mongo_conn *c, const uint8_t wh[12], const char *host, const char *ev, const char *uuid, int64_t at, const char *tag,
               uint8_t id[12]) {
    char b[512], hs[64] = "";
    if (host) snprintf(hs, sizeof hs, ",\"host\":\"%s\"", host);
    snprintf(b, sizeof b, "{\"event\":\"%s\"%s,\"ts_ns\":5,\"tgid\":9,\"uuid\":\"%s\",\"tag\":\"%s\"}", ev, hs, uuid, tag);
    return ins(c, wh, "endpoint", at, b, id);
}

typedef struct { int status; char *out; } res_t;
static res_t call_q(mongo_conn *db, const char *query) {
    http_req q; memset(&q, 0, sizeof q);
    http_resp r; memset(&r, 0, sizeof r);
    q.db = db;
    q.query.p = query; q.query.n = strlen(query);
    res_t x = { 0, NULL };
    int rc = proctree_api(&q, &r);
    x.status = rc == 0 ? r.status : 500;
    x.out = malloc(r.body.len + 1);
    if (x.out) { if (r.body.len) memcpy(x.out, r.body.p, r.body.len); x.out[r.body.len] = 0; }
    buf_free(&r.body); buf_free(&r.extra);
    return x;
}
static res_t call_id(mongo_conn *db, const uint8_t id[12]) {
    char q[40], h[25];
    bson_oid_to_hex(id, h);
    snprintf(q, sizeof q, "event=%s", h);
    return call_q(db, q);
}
static int has_tag(const res_t *r, const char *tag) {
    char k[96]; snprintf(k, sizeof k, "\"tag\":\"%s\"", tag);
    int n = 0;
    for (const char *p = r->out; p && (p = strstr(p, k)); p += strlen(k)) n++;
    return n;
}
static int tbuf_printf(buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int tbuf_printf(buf_t *b, const char *fmt, ...) {
    char t[256];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(t, sizeof t, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof t) return -1;
    return buf_append(b, t, (size_t)n);
}
static int count(const char *s, const char *needle) {
    int n = 0;
    for (const char *p = s; p && (p = strstr(p, needle)); p += strlen(needle)) n++;
    return n;
}

static void drop_coll(mongo_conn *c, const char *name) {
    bson_t d; bson_init(&d); bson_append_cstr(&d, "drop", name);
    buf_t r = { 0 };
    if (bson_finish(&d) == 0) (void)mongo_command(c, &d, &r);
    bson_free(&d); buf_free(&r);
}

static int64_t wall_ms(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static double mono_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + t.tv_nsec / 1e9; }

static void test_live(void) {
    if (load_conf()) { puts("proctree_test: mongo part SKIP (no conf)"); return; }
    mongo_cfg mc = { .host = mhost, .port = mport, .user = muser, .pass = mpass, .authdb = mauthdb, .db = mdb, .timeout_ms = 5000 };
    if (dbpool_init(&mc, 2) != 0) { puts("proctree_test: mongo part SKIP (pool)"); return; }
    mongo_conn *c = dbpool_get(5000);
    explicit_bzero(mpass, sizeof mpass);
    if (!c) { puts("proctree_test: mongo part SKIP (mongo unreachable)"); dbpool_fini(); return; }
    snprintf(COLL, sizeof COLL, "events_m15t_%ld", (long)getpid());
    proctree_set_collection(COLL);
    drop_coll(c, COLL);
    CHECK(bson_oid_generate(W1) == 0 && bson_oid_generate(W2) == 0);
    T0 = wall_ms() - 3600 * 1000;

    /* indexes on the test collection: every schema path + the compound one */
    CHECK(proctree_ensure_indexes(c, COLL) == 0);
    {
        bson_t cmd; bson_init(&cmd); bson_append_cstr(&cmd, "listIndexes", COLL);
        buf_t rep = { 0 }, js = { 0 };
        CHECK(bson_finish(&cmd) == 0 && mongo_command(c, &cmd, &rep) == 0 && bson_to_json(&js, rep.p, rep.len) == 0 &&
              buf_append_byte(&js, 0) == 0);
        const char *s = js.p ? (const char *)js.p : "";
        CHECK(strstr(s, "\"body_tree_uuid_ep\"") && strstr(s, "\"body_uuid_ep\"") && strstr(s, "\"body_seq_ep\"") &&
              strstr(s, "\"body_host_ep\"") && strstr(s, "\"webhook_body_seq_received_ep\""));
        CHECK(count(s, "\"partialFilterExpression\":{\"category\":\"endpoint\"}") >= 5);
        bson_free(&cmd); buf_free(&rep); buf_free(&js);
        CHECK(proctree_ensure_indexes(c, COLL) == 0);   /* idempotent */
    }

    uint8_t dummy[12], F0[12], F1[12], C1a[12], A1[12], L1[12], X[12], OTH[12], UNK[12], R1[12];
    int64_t t = T0;
    const char *chP[] = { "u-P", "u-G" };
    const char *chF[] = { "u-F", "u-P", "u-G" };
    const char *chC1[] = { "u-C1", "u-F", "u-P" };
    const char *chC2[] = { "u-C2", "u-C1", "u-F", "u-P" };
    const char *chS[3][3] = { { "u-S1", "u-P", "u-G" }, { "u-S2", "u-P", "u-G" }, { "u-S3", "u-P", "u-G" } };
    CHECK(exec2(c, W1, "h1", 10, t += 1000, "P", chP, 2, dummy, dummy) == 0);
    CHECK(exec2(c, W1, "h1", 11, t += 1000, "F", chF, 3, F0, F1) == 0);
    CHECK(exec2(c, W1, "h1", 12, t += 1000, "C1", chC1, 3, C1a, dummy) == 0);
    CHECK(exec2(c, W1, "h1", 13, t += 1000, "C2", chC2, 4, dummy, dummy) == 0);
    for (int i = 0; i < 3; i++) {
        char tg[8]; snprintf(tg, sizeof tg, "S%d", i + 1);
        CHECK(exec2(c, W1, "h1", 14 + i, t += 1000, tg, chS[i], 3, dummy, dummy) == 0);
    }
    CHECK(act(c, W1, "h1", "mmap", "u-F", t += 1000, "A1", A1) == 0);
    CHECK(act(c, W1, "h1", "send", "u-C1", t += 1000, "A2", dummy) == 0);
    CHECK(act(c, W1, "h1", "read", "u-F", t += 1000, "A3", dummy) == 0);
    /* host h2 on the same webhook: a "child" of u-F and activity for u-F; must never show up for h1 */
    const char *chX[] = { "u-X", "u-F", "u-P" };
    CHECK(exec2(c, W1, "h2", 11, t += 1000, "X", chX, 3, X, dummy) == 0);
    CHECK(act(c, W1, "h2", "mmap", "u-F", t += 1000, "A9", dummy) == 0);
    /* module reload on h1: seq 11 again with a new uuid, a few seconds after F's parts: must not merge into F */
    {
        char b[256];
        snprintf(b, sizeof b, "{\"event\":\"execve\",\"seq\":11,\"part\":1,\"host\":\"h1\",\"uuid\":\"u-R\",\"started\":true,\"tag\":\"R_1\"}");
        CHECK(ins(c, W1, "endpoint", T0 + 2000 + 5, b, R1) == 0);
        snprintf(b, sizeof b, "{\"event\":\"execve\",\"seq\":11,\"part\":2,\"host\":\"h1\",\"uuid\":\"u-R\",\"tag\":\"R_2\"}");
        CHECK(ins(c, W1, "endpoint", T0 + 2000 + 6, b, dummy) == 0);
    }
    /* legacy sender (no host) on W2 */
    const char *chL[] = { "u-L", "u-LP" };
    CHECK(exec2(c, W2, NULL, 1, t += 1000, "L", chL, 2, L1, dummy) == 0);
    /* not endpoint / unknown schema */
    CHECK(ins(c, W1, "other", t += 1000, "{\"event\":\"execve\",\"seq\":1,\"part\":0}", OTH) == 0);
    CHECK(ins(c, W1, "endpoint", t += 1000, "{\"foo\":1}", UNK) == 0);
    /* hostile shapes near F: a child whose host is an array holding "h1", and parts whose seq is an array / doc
     * holding 11 (Mongo equality would match both); none may join h1's tree */
    uint8_t HA[12], HD[12], BU[12], NU[12];
    CHECK(ins(c, W1, "endpoint", T0 + 2000 + 7, "{\"event\":\"execve\",\"part\":1,\"host\":\"h1\",\"seq\":[11],\"tag\":\"Q_a\"}", dummy) == 0);
    CHECK(ins(c, W1, "endpoint", T0 + 2000 + 8, "{\"event\":\"execve\",\"part\":1,\"host\":\"h1\",\"seq\":{\"v\":11},\"tag\":\"Q_d\"}", dummy) == 0);
    CHECK(ins(c, W1, "endpoint", t += 1000, "{\"event\":\"execve\",\"seq\":40,\"part\":0,\"host\":[\"h1\"],\"uuid\":\"u-HA\",\"ts_ns\":1,"
              "\"tag\":\"HA_0\",\"tree\":[{\"depth\":0,\"uuid\":\"u-HA\"},{\"depth\":1,\"uuid\":\"u-F\"}]}", HA) == 0);
    CHECK(ins(c, W1, "endpoint", t += 1000, "{\"event\":\"execve\",\"seq\":41,\"part\":0,\"host\":{\"h\":\"h1\"},\"uuid\":\"u-HD\",\"ts_ns\":1,"
              "\"tag\":\"HD_0\",\"tree\":[{\"depth\":0,\"uuid\":\"u-HD\"},{\"depth\":1,\"uuid\":\"u-F\"}]}", HD) == 0);
    {   /* focus keys that are not usable: oversized string uuid, numeric uuid */
        char *b = malloc(2200);
        CHECK(b != NULL);
        if (b) {
            int o = snprintf(b, 2200, "{\"event\":\"mmap\",\"host\":\"h1\",\"ts_ns\":5,\"tgid\":9,\"tag\":\"BU\",\"uuid\":\"");
            memset(b + o, 'u', 2000); o += 2000;
            snprintf(b + o, (size_t)(2200 - o), "\"}");
            CHECK(ins(c, W1, "endpoint", t += 1000, b, BU) == 0);
            free(b);
        }
        CHECK(ins(c, W1, "endpoint", t += 1000, "{\"event\":\"execve\",\"seq\":42,\"part\":0,\"host\":\"h1\",\"uuid\":5,\"ts_ns\":1,"
                  "\"tag\":\"NU_0\",\"tree\":[{\"depth\":0,\"uuid\":5}]}", NU) == 0);
    }
    dbpool_put(c, 0);
    c = NULL;   /* the handler takes its own connection from the pool */

    /* focus = F part 1 (exec line without a tree: its own uuid is the key) */
    res_t r = call_id(NULL, F1);
    CHECK(r.status == 200);
    if (getenv("PT_DUMP")) printf("%s\n", r.out ? r.out : "");
    if (r.status != 200) fprintf(stderr, "  body: %.300s\n", r.out ? r.out : "");
    CHECK(r.out && strstr(r.out, "{\"schema\":\"linux-kp\",\"schema_version\":1,\"os\":\"linux\",\"focus\":\"u-F\","));
    CHECK(r.out && strstr(r.out, "\"host_scoped\":true"));
    CHECK(has_tag(&r, "F_0") == 1 && has_tag(&r, "F_1") == 1);                                  /* focus parts */
    CHECK(has_tag(&r, "C1_0") == 1 && has_tag(&r, "C1_1") == 1 && has_tag(&r, "C2_0") == 1 && has_tag(&r, "C2_1") == 1);   /* descendants + parts */
    CHECK(has_tag(&r, "S1_0") == 1 && has_tag(&r, "S2_0") == 1 && has_tag(&r, "S3_0") == 1 && has_tag(&r, "S3_1") == 1);   /* siblings */
    CHECK(has_tag(&r, "P_0") == 1);                                                              /* parent's own exec (via parent key) */
    CHECK(has_tag(&r, "A1") == 1 && has_tag(&r, "A2") == 1 && has_tag(&r, "A3") == 1);           /* activity by uuid */
    CHECK(has_tag(&r, "X_0") == 0 && has_tag(&r, "X_1") == 0 && has_tag(&r, "A9") == 0);         /* other host never mixes */
    CHECK(has_tag(&r, "R_1") == 0 && has_tag(&r, "R_2") == 0);                                   /* reused seq not merged */
    CHECK(has_tag(&r, "L_0") == 0);
    CHECK(has_tag(&r, "Q_a") == 0 && has_tag(&r, "Q_d") == 0);                              /* non-scalar seq never a part */
    CHECK(has_tag(&r, "HA_0") == 0 && has_tag(&r, "HD_0") == 0);                            /* non-string host never in scope */
    CHECK(r.out && !strstr(r.out, "\"truncated\""));
    CHECK(r.out && strstr(r.out, "\"received_at\":") && strstr(r.out, "\"body\":{"));
    free(r.out);

    /* focus = F part 0 (tree line): same tree */
    r = call_id(NULL, F0);
    CHECK(r.status == 200 && has_tag(&r, "F_1") == 1 && has_tag(&r, "C2_1") == 1 && has_tag(&r, "R_1") == 0);
    free(r.out);
    /* focus = an activity line: key = its uuid */
    r = call_id(NULL, A1);
    CHECK(r.status == 200 && r.out && strstr(r.out, "\"focus\":\"u-F\"") && has_tag(&r, "F_0") == 1 && has_tag(&r, "C1_0") == 1 && has_tag(&r, "A9") == 0);
    free(r.out);
    /* focus on h2: sees its own line, not h1's tree */
    r = call_id(NULL, X);
    CHECK(r.status == 200 && has_tag(&r, "X_0") == 1 && has_tag(&r, "X_1") == 1 && has_tag(&r, "F_0") == 0 && has_tag(&r, "C1_0") == 0);
    free(r.out);
    /* reload line: only its own parts, never F's */
    r = call_id(NULL, R1);
    CHECK(r.status == 200 && r.out && strstr(r.out, "\"focus\":\"u-R\"") && has_tag(&r, "R_1") == 1 && has_tag(&r, "R_2") == 1 &&
          has_tag(&r, "F_0") == 0 && has_tag(&r, "F_1") == 0);
    free(r.out);
    /* legacy, no host */
    r = call_id(NULL, L1);
    CHECK(r.status == 200 && r.out && strstr(r.out, "\"host_scoped\":false") && has_tag(&r, "L_0") == 1 && has_tag(&r, "L_1") == 1 &&
          has_tag(&r, "F_0") == 0);
    free(r.out);

    /* caps: siblings 2 (newest first), activity 1 per key */
    CHECK(proctree_set_limits(2000, 2, 1, 600) == 0);
    r = call_id(NULL, F1);
    if (getenv("PT_DUMP")) printf("%s\n", r.out ? r.out : "");
    CHECK(r.status == 200 && r.out && strstr(r.out, "\"truncated\":{"));
    /* act_max counts per (node, kind): u-F has one mmap (A1) and one read (A3), u-C1 one send (A2): none over */
    CHECK(r.out && !strstr(r.out, "\"siblings\":0,") && strstr(r.out, "\"activity\":0}"));
    CHECK(has_tag(&r, "S3_0") == 1 && has_tag(&r, "S2_0") == 1 && has_tag(&r, "S1_0") == 0 && has_tag(&r, "P_0") == 0);
    CHECK(has_tag(&r, "A1") == 1 && has_tag(&r, "A3") == 1 && has_tag(&r, "A2") == 1);
    free(r.out);
    /* sib/act 0 disables those steps without flagging truncation */
    CHECK(proctree_set_limits(2000, 0, 0, 600) == 0);
    r = call_id(NULL, F1);
    CHECK(r.status == 200 && r.out && !strstr(r.out, "\"truncated\"") && has_tag(&r, "S1_0") == 0 && has_tag(&r, "A1") == 0 && has_tag(&r, "C2_0") == 1);
    free(r.out);
    /* overall events cap */
    CHECK(proctree_set_limits(4, 50, 200, 600) == 0);
    r = call_id(NULL, F1);
    CHECK(r.status == 200 && r.out && strstr(r.out, "\"truncated\":{") && count(r.out, "\"tag\":") <= 4);
    free(r.out);
    CHECK(proctree_set_limits(2000, 50, 200, 600) == 0);

    /* 400 / 404 / 422 */
    r = call_q(NULL, "event=zz"); CHECK(r.status == 400); free(r.out);
    r = call_q(NULL, ""); CHECK(r.status == 400); free(r.out);
    r = call_q(NULL, "event=0123456789abcdef01234567&x=1"); CHECK(r.status == 400); free(r.out);
    r = call_q(NULL, "event=0123456789ABCDEF0123456G"); CHECK(r.status == 400); free(r.out);
    uint8_t nid[12]; CHECK(bson_oid_generate(nid) == 0);
    r = call_id(NULL, nid); CHECK(r.status == 404); free(r.out);
    r = call_id(NULL, OTH); CHECK(r.status == 422 && r.out && strstr(r.out, "\"error\":\"no_tree\"") && strstr(r.out, "\"schema\":null")); free(r.out);
    r = call_id(NULL, UNK); CHECK(r.status == 422 && r.out && strstr(r.out, "\"schema\":null")); free(r.out);
    r = call_q(NULL, "event=0123456789abcdef01234567&event=0123456789abcdef01234567"); CHECK(r.status == 400); free(r.out);
    r = call_q(NULL, "x=1&event=0123456789abcdef01234567"); CHECK(r.status == 400); free(r.out);
    /* unusable focus keys: oversized string, number */
    r = call_id(NULL, BU); CHECK(r.status == 422 && r.out && strstr(r.out, "\"error\":\"no_tree\"")); free(r.out);
    r = call_id(NULL, NU); CHECK(r.status == 422 && r.out && strstr(r.out, "\"error\":\"no_tree\"")); free(r.out);
    /* focus whose host is an array / a doc */
    r = call_id(NULL, HA); CHECK(r.status == 422 && r.out && strstr(r.out, "\"reason\":\"bad_host\"")); free(r.out);
    r = call_id(NULL, HD); CHECK(r.status == 422 && r.out && strstr(r.out, "\"reason\":\"bad_host\"")); free(r.out);

    /* output cap (PT_OUT_MAX via test hook): non-focus lines are cut, the focus always stays */
    proctree_set_test_caps(0, 3000);
    r = call_id(NULL, F1);
    CHECK(r.status == 200 && r.out && strlen(r.out) <= 3000 && has_tag(&r, "F_1") == 1 && strstr(r.out, "\"truncated\":{"));
    CHECK(count(r.out ? r.out : "", "\"tag\":") < 10);
    free(r.out);
    proctree_set_test_caps(0, 600);   /* smaller than one line + envelope: focus only */
    r = call_id(NULL, F1);
    CHECK(r.status == 200 && r.out && has_tag(&r, "F_1") == 1 && count(r.out, "\"tag\":") == 1 && strstr(r.out, "\"truncated\":{"));
    free(r.out);
    proctree_set_test_caps(64, 0);    /* the focus alone is over the store cap */
    r = call_id(NULL, F1);
    CHECK(r.status == 422 && r.out && strstr(r.out, "\"reason\":\"too_large\""));
    free(r.out);
    proctree_set_test_caps(0, 0);

    c = dbpool_get(5000);
    CHECK(c != NULL);
    uint8_t DP[12], NZ[12], PP1[12];
    if (c) {
        /* chain longer than PT_DEPTH_MAX (5000 elements): walk is bounded, the request still answers */
        buf_t b = { 0 };
        int ok = tbuf_printf(&b, "{\"event\":\"execve\",\"seq\":70,\"part\":0,\"host\":\"h3\",\"uuid\":\"u-D0\",\"ts_ns\":1,\"tag\":\"DP_0\",\"tree\":[") == 0;
        for (int i = 0; ok && i < 5000; i++) ok = tbuf_printf(&b, "%s{\"depth\":%d,\"uuid\":\"u-D%d\"}", i ? "," : "", i, i) == 0;
        ok = ok && tbuf_printf(&b, "]}") == 0 && buf_append_byte(&b, 0) == 0;
        CHECK(ok);
        if (ok) CHECK(ins(c, W1, "endpoint", t += 1000, (const char *)b.p, DP) == 0);
        buf_free(&b);
        /* activity starvation: 300 mmaps of u-N must not hide the one send of its child u-M */
        const char *chN[] = { "u-N", "u-NP" }, *chM[] = { "u-M", "u-N", "u-NP" };
        CHECK(exec2(c, W2, "h4", 80, t += 1000, "N", chN, 2, NZ, dummy) == 0);
        CHECK(exec2(c, W2, "h4", 81, t += 1000, "M", chM, 3, dummy, dummy) == 0);
        int bad = 0;
        for (int i = 0; i < 300; i++) bad |= act(c, W2, "h4", "mmap", "u-N", t + 1 + i, "NM", dummy);
        CHECK(bad == 0);
        t += 1000;
        CHECK(act(c, W2, "h4", "send", "u-M", t += 1000, "MS", dummy) == 0);
        /* a lone exec with many part lines: the part-candidate byte cap is what overflows */
        const char *chPP[] = { "u-PP" };
        CHECK(exec2(c, W2, "h5", 90, t += 1000, "PP", chPP, 1, dummy, PP1) == 0);
        bad = 0;
        for (int i = 0; i < 100; i++) {
            char pb[160];
            snprintf(pb, sizeof pb, "{\"event\":\"execve\",\"seq\":90,\"part\":%d,\"host\":\"h5\",\"uuid\":\"u-PP\",\"tag\":\"PX\"}", i + 2);
            bad |= ins(c, W2, "endpoint", t + 2 + i, pb, dummy);
        }
        CHECK(bad == 0);
        t += 1000;

        /* the sibling query uses the tree.uuid index */
        pt_scope sc; memset(&sc, 0, sizeof sc);
        memcpy(sc.webhook, W1, 12);
        bson_t fl; bson_init(&fl);
        CHECK(pt_build_siblings(&fl, &sc, "body.tree", "uuid", "depth", "u-P") == 0 && bson_finish(&fl) == 0);
        bson_t cmd; bson_init(&cmd);
        bson_append_doc_begin(&cmd, "explain");
        bson_append_cstr(&cmd, "find", COLL);
        bson_append_raw_doc(&cmd, "filter", BSON_T_DOC, bson_data(&fl), bson_len(&fl));
        bson_append_doc_end(&cmd);
        bson_append_cstr(&cmd, "verbosity", "queryPlanner");
        buf_t rep = { 0 }, js = { 0 };
        CHECK(bson_finish(&cmd) == 0 && mongo_command(c, &cmd, &rep) == 0 && bson_to_json(&js, rep.p, rep.len) == 0 &&
              buf_append_byte(&js, 0) == 0);
        const char *s = js.p ? (const char *)js.p : "";
        const char *wp = strstr(s, "\"winningPlan\"");
        if (getenv("PT_DUMP")) printf("explain: %.600s\n", wp ? wp : s);
        CHECK(wp && strstr(wp, "\"IXSCAN\"") && strstr(wp, "\"indexName\":\"body_tree_uuid_ep\""));
        bson_free(&fl); bson_free(&cmd); buf_free(&rep); buf_free(&js);
        dbpool_put(c, 0);
        c = NULL;
    }
    r = call_id(NULL, DP);
    CHECK(r.status == 200 && r.out && has_tag(&r, "DP_0") == 1 && strstr(r.out, "\"focus\":\"u-D0\""));
    free(r.out);
    CHECK(proctree_set_limits(50, 50, 5, 600) == 0);
    r = call_id(NULL, NZ);
    if (getenv("PT_DUMP")) printf("%s\n", r.out ? r.out : "");
    CHECK(r.status == 200 && r.out && has_tag(&r, "MS") == 1 && has_tag(&r, "NM") == 5 && strstr(r.out, "\"truncated\":{") &&
          !strstr(r.out, "\"activity\":0}"));
    free(r.out);
    CHECK(proctree_set_limits(2000, 50, 200, 600) == 0);
    r = call_id(NULL, PP1);
    CHECK(r.status == 200 && r.out && !strstr(r.out, "\"truncated\"") && has_tag(&r, "PX") == 100);
    free(r.out);
    /* candidate byte cap (store cap via test hook): part candidates over it flag truncated.parts, focus kept */
    proctree_set_test_caps(1500, 0);
    r = call_id(NULL, PP1);
    if (getenv("PT_DUMP")) fprintf(stderr, "STORECAP %d %s\n", r.status, r.out ? r.out : "");
    CHECK(r.status == 200 && r.out && has_tag(&r, "PP_1") == 1 && strstr(r.out, "\"truncated\":{\"parts\":") &&
          !strstr(r.out, "\"parts\":0,") && has_tag(&r, "PX") < 100);
    free(r.out);
    proctree_set_test_caps(0, 0);

    /* cost of the per-row "schema" detect used by /api/events and search rows (crew-2 M15 note) */
    {
        const char *bodies[] = {
            "{\"event\":\"execve\",\"seq\":11,\"part\":0,\"host\":\"h1\",\"uuid\":\"u-F\",\"ts_ns\":1,\"tree\":[{\"depth\":0,\"uuid\":\"u-F\"}]}",
            "{\"event\":\"mmap\",\"host\":\"h1\",\"ts_ns\":5,\"tgid\":9,\"uuid\":\"u-F\",\"path\":\"/usr/lib/libc.so.6\"}",
            "{\"msg\":\"hello\",\"level\":\"info\",\"n\":3}" };
        for (int b = 0; b < 3; b++) {
            bson_t d; bson_init(&d);
            json_doc *jd = NULL; size_t sk = 0;
            CHECK(json_parse(bodies[b], strlen(bodies[b]), &jd) == 0 && json_to_bson_append(&d, "b", json_root(jd), &sk) == 0 && bson_finish(&d) == 0);
            json_free(jd);
            bson_iter it; const uint8_t *bp = NULL; size_t bl = 0;
            CHECK(bson_find(d.b.p, d.b.len, "b", &it) == 1 && bson_iter_doc(&it, &bp, &bl) == 0);
            const int N = 200000;
            int hit = 0;
            double t0 = mono_s();
            for (int i = 0; i < N; i++) { const schema_t *s = schema_acquire_detect(bp, bl); if (s) { hit++; schema_release(s); } }
            double dt = mono_s() - t0;
            printf("proctree_test: schema detect %s: %.0f ns/row (%d/%d matched)\n", b == 0 ? "execve" : b == 1 ? "mmap" : "non-kp",
                   dt * 1e9 / N, hit, N);
            CHECK(b == 2 ? hit == 0 : hit == N);
            bson_free(&d);
        }
    }

    c = dbpool_get(5000);
    if (c) { drop_coll(c, COLL); dbpool_put(c, 0); }
    CHECK(c != NULL);
    dbpool_fini();
    /* DB unavailable (pool shut down: dbpool_get returns NULL) -> 503 */
    r = call_id(NULL, F1);
    CHECK(r.status == 503 && r.out && strstr(r.out, "db_unavailable"));
    free(r.out);
}

int main(void) {
    test_builders();
    char err[320];
    if (schema_registry_init("web/schemas", err, sizeof err) != 0) {
        fprintf(stderr, "proctree_test: schema registry: %s\n", err);
        g_run++; g_fail++;
    } else {
        test_live();
        schema_registry_shutdown();
    }
    printf("proctree_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
