/* archive_ttl_test.c — M10-R (D57): retention setter range, listIndexes scan, create/convert/update/ok decision, the
 * createIndexes / dropIndexes command builders (no collMod) and GET /api/archive/policy through router_dispatch (no DB). OWNER: crew-2. */
#include "alerts_api.h"
#include "api.h"
#include "auth.h"
#include "router.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* One index entry of a listIndexes reply: ttl < 0 = no expireAfterSeconds; dbl = store it as a double. */
typedef struct { const char *k1, *k2, *name; int64_t ttl; int dbl; } ix;
static void reply(bson_t *b, const ix *v, int n) {
    bson_init(b);
    bson_append_doc_begin(b, "cursor");
    bson_append_int64(b, "id", 0);
    bson_append_cstr(b, "ns", "siem.alerts");
    bson_append_array_begin(b, "firstBatch");
    for (int i = 0; i < n; i++) {
        char k[8];
        snprintf(k, sizeof k, "%d", i);
        bson_append_doc_begin(b, k);
        bson_append_int32(b, "v", 2);
        bson_append_doc_begin(b, "key");
        bson_append_int32(b, v[i].k1, -1);
        if (v[i].k2) bson_append_int32(b, v[i].k2, 1);
        bson_append_doc_end(b);
        if (v[i].name) bson_append_cstr(b, "name", v[i].name);
        if (v[i].ttl >= 0) {
            if (v[i].dbl) bson_append_double(b, "expireAfterSeconds", (double)v[i].ttl);
            else bson_append_int32(b, "expireAfterSeconds", (int32_t)v[i].ttl);
        }
        bson_append_doc_end(b);
    }
    bson_append_array_end(b);
    bson_append_doc_end(b);
    bson_append_double(b, "ok", 1);
}
static int scan(const ix *v, int n, alerts_ttl_state *st) {
    bson_t b;
    reply(&b, v, n);
    int rc = bson_finish(&b);
    if (rc == 0) rc = alerts_ttl_scan(b.b.p, b.b.len, st);
    bson_free(&b);
    return rc;
}

static int s_is(const bson_t *b, const char *path, const char *want) {
    bson_iter it;
    str_t s;
    return bson_find(b->b.p, b->b.len, path, &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, want);
}
static int i_is(const bson_t *b, const char *path, int64_t want) {
    bson_iter it;
    int64_t x;
    return bson_find(b->b.p, b->b.len, path, &it) == 1 && bson_iter_as_int64(&it, &x) == 0 && x == want;
}

static char g_cookie[256];
static http_resp g_resp;
static int get(const char *path, int authed) {
    http_req r;
    memset(&r, 0, sizeof r);
    r.method = HTTP_GET;
    r.path = (str_t){ path, strlen(path) };
    r.query = (str_t){ "", 0 };
    r.body = (const uint8_t *)"";
    if (authed) r.cookie = (str_t){ g_cookie, strlen(g_cookie) };
    http_resp_free(&g_resp);
    memset(&g_resp, 0, sizeof g_resp);
    if (router_dispatch(&r, &g_resp) != 0) return -1;
    return g_resp.status;
}
static int body_is(const char *s) { return g_resp.body.len == strlen(s) && !memcmp(g_resp.body.p, s, g_resp.body.len); }

int main(void) {
    /* retention setter: default 30, 1..3650 */
    CHECK(alerts_retention_days() == 30);
    CHECK(alerts_set_retention_days(0) == -EINVAL && alerts_set_retention_days(3651) == -EINVAL && alerts_set_retention_days(-5) == -EINVAL);
    CHECK(alerts_retention_days() == 30);
    CHECK(alerts_set_retention_days(1) == 0 && alerts_retention_days() == 1);
    CHECK(alerts_set_retention_days(3650) == 0 && alerts_retention_days() == 3650);
    CHECK(alerts_set_retention_days(30) == 0);

    /* listIndexes scan + decision */
    alerts_ttl_state st;
    const ix id = { "_id", NULL, "_id_", -1, 0 };
    {
        ix v[] = { id, { "matched_at", NULL, "matched", -1, 0 }, { "closure.closed_at", "rule_id", "compound", -1, 0 } };
        CHECK(scan(v, 3, &st) == 0 && !st.found && alerts_ttl_action(&st, 30) == ALERTS_TTL_CREATE);   /* compound is not it */
        CHECK(scan(v, 0, &st) == 0 && !st.found);
    }
    {
        ix v[] = { id, { "closure.closed_at", NULL, "closed_at", -1, 0 } };   /* M10's live plain index */
        CHECK(scan(v, 2, &st) == 0 && st.found && !st.has_ttl && !strcmp(st.name, "closed_at"));
        CHECK(alerts_ttl_action(&st, 30) == ALERTS_TTL_CONVERT);
    }
    {
        ix v[] = { id, { "closure.closed_at", NULL, "closed_at", 30 * 86400, 0 } };
        CHECK(scan(v, 2, &st) == 0 && st.found && st.has_ttl && st.ttl == 2592000);
        CHECK(alerts_ttl_action(&st, 30) == ALERTS_TTL_OK && alerts_ttl_action(&st, 31) == ALERTS_TTL_UPDATE);
        v[1].dbl = 1;   /* the server may hand it back as a double */
        CHECK(scan(v, 2, &st) == 0 && st.has_ttl && st.ttl == 2592000 && alerts_ttl_action(&st, 30) == ALERTS_TTL_OK);
    }
    {
        ix v[] = { { "closure.closed_at", NULL, "plain", -1, 0 }, { "closure.closed_at", NULL, "custom_ttl", 86400, 0 } };
        CHECK(scan(v, 2, &st) == 0 && st.has_ttl && !strcmp(st.name, "custom_ttl") && alerts_ttl_action(&st, 1) == ALERTS_TTL_OK);
        ix w[] = { v[1], v[0] };
        CHECK(scan(w, 2, &st) == 0 && st.has_ttl && !strcmp(st.name, "custom_ttl"));
    }
    {   /* malformed replies */
        ix v[] = { { "closure.closed_at", NULL, NULL, -1, 0 } };   /* no name */
        CHECK(scan(v, 1, &st) == -EBADMSG);
        bson_t b;
        bson_init(&b);
        bson_append_double(&b, "ok", 1);
        CHECK(bson_finish(&b) == 0 && alerts_ttl_scan(b.b.p, b.b.len, &st) == -EBADMSG);
        bson_free(&b);
        bson_init(&b);
        bson_append_doc_begin(&b, "cursor");
        bson_append_array_begin(&b, "firstBatch");
        bson_append_int32(&b, "0", 7);
        bson_append_array_end(&b);
        bson_append_doc_end(&b);
        CHECK(bson_finish(&b) == 0 && alerts_ttl_scan(b.b.p, b.b.len, &st) == -EBADMSG);
        bson_free(&b);
        char big[200];
        memset(big, 'n', sizeof big - 1);
        big[sizeof big - 1] = 0;
        ix w[] = { { "closure.closed_at", NULL, big, -1, 0 } };   /* name longer than the state buffer */
        CHECK(scan(w, 1, &st) == -EBADMSG);
        ix x[] = { { "closure.closed_at", NULL, "closed_at", -1, 0 } };
        bson_init(&b);
        reply(&b, x, 1);
        CHECK(bson_finish(&b) == 0);
        CHECK(alerts_ttl_scan(b.b.p, b.b.len - 1, &st) == -EBADMSG);   /* truncated */
        bson_free(&b);
    }

    /* command builders */
    {
        bson_t c;
        bson_iter it;
        CHECK(alerts_ttl_create_cmd(&c, 30) == 0);
        CHECK(s_is(&c, "createIndexes", "alerts") && s_is(&c, "indexes.0.name", "closed_at"));
        CHECK(i_is(&c, "indexes.0.expireAfterSeconds", 2592000) && bson_find(c.b.p, c.b.len, "indexes.1", &it) != 1);
        const uint8_t *kd;
        size_t kl;
        CHECK(bson_find(c.b.p, c.b.len, "indexes.0.key", &it) == 1 && bson_iter_doc(&it, &kd, &kl) == 0 &&
              bson_iter_init(&it, kd, kl) == 0 && bson_iter_next(&it) == 1 && !strcmp(it.key, "closure.closed_at") &&
              bson_iter_next(&it) == 0);
        bson_free(&c);
        CHECK(alerts_ttl_create_cmd(&c, 3650) == 0 && i_is(&c, "indexes.0.expireAfterSeconds", 315360000));
        bson_free(&c);
        CHECK(alerts_ttl_create_cmd(&c, 0) == -EINVAL);
        bson_free(&c);
        CHECK(alerts_ttl_create_cmd(&c, 3651) == -EINVAL);
        bson_free(&c);
        CHECK(alerts_ttl_drop_cmd(&c, "closed_at") == 0);
        CHECK(s_is(&c, "dropIndexes", "alerts") && s_is(&c, "index", "closed_at"));
        CHECK(!memmem(c.b.p, c.b.len, "collMod", 7));
        bson_free(&c);
        CHECK(alerts_ttl_drop_cmd(&c, "my_old_ttl") == 0 && s_is(&c, "index", "my_old_ttl"));
        bson_free(&c);
        CHECK(alerts_ttl_drop_cmd(&c, "") == -EINVAL);
        bson_free(&c);
        CHECK(alerts_ttl_drop_cmd(&c, NULL) == -EINVAL);
        bson_free(&c);
        for (int d = 1; d <= 3650; d += 3649) {   /* no builder emits collMod */
            CHECK(alerts_ttl_create_cmd(&c, d) == 0 && !memmem(c.b.p, c.b.len, "collMod", 7));
            bson_free(&c);
        }
    }

    /* GET /api/archive/policy */
    CHECK(auth_init("0123456789abcdef0123456789abcdef-admin") == 0);
    buf_t sc = { 0 };
    CHECK(auth_login_at((str_t){ "0123456789abcdef0123456789abcdef-admin", 38 }, &sc, (int64_t)time(NULL), 0) == 0);
    const char *semi = sc.len ? memchr(sc.p, ';', sc.len) : NULL;
    size_t cn = semi ? (size_t)((const uint8_t *)semi - sc.p) : 0;
    CHECK(cn > 0 && cn < sizeof g_cookie);
    if (cn >= sizeof g_cookie) cn = 0;
    memcpy(g_cookie, sc.p, cn);
    buf_free(&sc);
    api_register();
    CHECK(get("/api/archive/policy", 1) == 200 && body_is("{\"retention_days\":30}"));
    CHECK(alerts_set_retention_days(90) == 0 && get("/api/archive/policy", 1) == 200 && body_is("{\"retention_days\":90}"));
    CHECK(get("/api/archive/policy", 0) == 401);
    CHECK(get("/api/archive/policyx", 1) != 200 && get("/api/archive/", 1) != 200);
    http_resp_free(&g_resp);

    printf("archive_ttl_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
