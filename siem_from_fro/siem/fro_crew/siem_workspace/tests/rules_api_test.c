/* rules_api_test.c — D51: rules_def_parse (shared by POST and PUT /api/rules) and the PUT/POST routes driven
 * through router_dispatch with a real session and no DB (validation answers before any Mongo call). OWNER: crew-2. */
#include "api.h"
#include "auth.h"
#include "router.h"
#include "rules.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define ID1 "0123456789abcdef01234567"
#define ID2 "fedcba9876543210fedcba98"
#define SRC ",\"sources\":[\"" ID1 "\"]"
#define BASIC "{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"]" SRC "}"

static rule_def g_r;
static char g_err[160];
static int p(const char *js) {
    json_doc *d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return 99;
    int rc = rules_def_parse(json_root(d), &g_r, g_err, sizeof g_err);
    json_free(d);
    return rc;
}

static char g_cookie[256];
static http_resp g_resp;
static int call(int method, const char *path, const char *query, const char *body) {
    http_req r;
    memset(&r, 0, sizeof r);
    r.method = method;
    r.path = (str_t){ path, strlen(path) };
    r.query = (str_t){ query, strlen(query) };
    r.body = (const uint8_t *)body;
    r.body_len = strlen(body);
    r.cookie = (str_t){ g_cookie, strlen(g_cookie) };
    r.csrf = (str_t){ "1", 1 };
    http_resp_free(&g_resp);
    memset(&g_resp, 0, sizeof g_resp);
    if (router_dispatch(&r, &g_resp) != 0) return -1;
    return g_resp.status;
}
static int body_is(const char *s) { return g_resp.body.len == strlen(s) && !memcmp(g_resp.body.p, s, g_resp.body.len); }
static int body_has(const char *s) { return g_resp.body.len && memmem(g_resp.body.p, g_resp.body.len, s, strlen(s)) != NULL; }

int main(void) {
    /* rules_def_parse: accepted */
    CHECK(p(BASIC) == 0 && g_r.basic && g_r.nsrc == 1 && g_r.nterm[0] == 1 && g_r.nterm[1] == 0 && g_r.enabled == 1);
    CHECK(p("{\"name\":\"n\",\"mode\":\"simple\",\"pattern\":\"abc\",\"enabled\":false" SRC "}") == 0 && !g_r.basic && !g_r.enabled);
    CHECK(p("{\"name\":\"n\",\"mode\":\"hex\",\"pattern\":\"41 42\"" SRC "}") == 0);
    CHECK(p("{\"name\":\"n\",\"mode\":\"nosql\",\"pattern\":\"{\\\"category\\\":\\\"x\\\"}\"" SRC "}") == 0);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"a\"],\"sources\":[\"" ID2 "\",\"" ID1 "\",\"" ID2 "\"]}") == 0 && g_r.nsrc == 2);
    /* rules_def_parse: rejected */
    CHECK(p("{}") == -EINVAL && !strcmp(g_err, "invalid rule definition"));
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"]}") == -EINVAL);                       /* no sources */
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"sources\":[]}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"sources\":\"" ID1 "\"}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"sources\":[\"0123\"]}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"categories\":[\"network\"]" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"pattern\":\"x\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"simple\",\"pattern\":\"abc\",\"present\":[\"a\"]" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"simple\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"regex\",\"pattern\":\"abc\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"\",\"mode\":\"simple\",\"pattern\":\"abc\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"a\\u0000b\",\"mode\":\"simple\",\"pattern\":\"abc\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"simple\",\"pattern\":\"abc\",\"enabled\":1" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"simple\",\"pattern\":\"abc\",\"x\":1" SRC "}") == -EINVAL);
    /* D62 email fields on rules */
    CHECK(p(BASIC) == 0 && !g_r.email && !g_r.have_email && !g_r.have_to);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_on_alert\":true,\"email_to\":\"soc@example.com\"" SRC "}") == 0
          && g_r.email && g_r.have_email && g_r.have_to && g_r.email_to.n == 15);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_to\":\"\"" SRC "}") == 0 && g_r.have_to && !g_r.email_to.n);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_on_alert\":1" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_to\":\"not an address\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_to\":\"a@b.c\\r\\nRCPT TO:<x@y.z>\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"email_to\":7" SRC "}") == -EINVAL);
    {   /* rules_email_json: email_to omitted when empty */
        buf_t b = { 0 };
        CHECK(rules_email_json(&b, 0, (str_t){ "", 0 }) == 0 && b.len == 23 && !memcmp(b.p, ",\"email_on_alert\":false", 23));
        b.len = 0;
        CHECK(rules_email_json(&b, 1, (str_t){ "a@b.c", 5 }) == 0 && b.len == sizeof ",\"email_on_alert\":true,\"email_to\":\"a@b.c\"" - 1 && !memcmp(b.p, ",\"email_on_alert\":true,\"email_to\":\"a@b.c\"", sizeof ",\"email_on_alert\":true,\"email_to\":\"a@b.c\"" - 1));
        buf_free(&b);
    }
    CHECK(p("{\"name\":\"n\",\"mode\":\"nosql\",\"pattern\":\"{\\\"$where\\\":1}\"" SRC "}") == -EINVAL);
    CHECK(p("{\"name\":\"n\",\"mode\":\"hex\",\"pattern\":\"4\"" SRC "}") == -EINVAL && strcmp(g_err, "invalid rule definition"));
    {   /* name 128 ok, 129 not; 17 present terms → specific message */
        char js[512], nm[130];
        memset(nm, 'x', 129); nm[129] = 0;
        snprintf(js, sizeof js, "{\"name\":\"%s\",\"mode\":\"simple\",\"pattern\":\"a\"" SRC "}", nm);
        CHECK(p(js) == -EINVAL);
        nm[128] = 0;
        snprintf(js, sizeof js, "{\"name\":\"%s\",\"mode\":\"simple\",\"pattern\":\"a\"" SRC "}", nm);
        CHECK(p(js) == 0);
        size_t n = (size_t)snprintf(js, sizeof js, "{\"name\":\"n\",\"mode\":\"basic\"" SRC ",\"present\":[");
        for (int i = 0; i < 17; i++) n += (size_t)snprintf(js + n, sizeof js - n, "%s\"t%d\"", i ? "," : "", i);
        snprintf(js + n, sizeof js - n, "]}");
        CHECK(p(js) == -EINVAL && !strcmp(g_err, "present: at most 16 terms"));
    }

    /* routes: one session, no DB */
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
    static const char NF[] = "{\"error\":\"not_found\",\"message\":\"not found\"}";
    /* malformed / missing id → the same 404 body as DELETE of an unknown rule */
    CHECK(call(HTTP_PUT, "/api/rules/zzz", "", BASIC) == 404 && body_is(NF));
    CHECK(call(HTTP_PUT, "/api/rules/", "", BASIC) == 404 && body_is(NF));
    CHECK(call(HTTP_PUT, "/api/rules/" ID1 "0", "", BASIC) == 404 && body_is(NF));
    CHECK(call(HTTP_PUT, "/api/rules/" ID1 "/x", "", BASIC) == 404 && body_is(NF));
    CHECK(call(HTTP_PUT, "/api/rules/" ID1, "a=1", BASIC) == 404 && body_is(NF));
    /* same validation and messages on both paths */
    static const char *const bad[] = {
        "{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"]}",
        "{\"name\":\"n\",\"mode\":\"basic\",\"present\":[\"abc\"],\"categories\":[\"network\"]" SRC "}",
        "{\"name\":\"n\",\"mode\":\"hex\",\"pattern\":\"4\"" SRC "}",
        "[]", "nope", "",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        char post[256];
        CHECK(call(HTTP_POST, "/api/rules", "", bad[i]) == 400);
        snprintf(post, sizeof post, "%.*s", (int)g_resp.body.len, (const char *)g_resp.body.p);
        CHECK(call(HTTP_PUT, "/api/rules/" ID1, "", bad[i]) == 400 && body_is(post));
    }
    CHECK(call(HTTP_PUT, "/api/rules/" ID1, "", bad[0]) == 400 && body_has("invalid rule definition"));
    /* a valid body gets past validation to the DB (none here → 503) */
    CHECK(call(HTTP_PUT, "/api/rules/" ID1, "", BASIC) == 503);
    CHECK(call(HTTP_POST, "/api/rules", "", BASIC) == 503);
    /* M13 PATCH /api/webhooks/{id}: validation before the DB */
    static const char *const pbad[] = { "{\"name\":\"x\"}", "{\"token\":\"x\"}", "{\"category\":\"x\"}", "{\"transport\":\"http\"}" };
    for (size_t i = 0; i < sizeof pbad / sizeof *pbad; i++)
        CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", pbad[i]) == 400 && body_has("immutable field"));
    static const char *const pbad2[] = { "{\"colour\":1}", "{\"alert_on_hit\":\"yes\"}", "{\"email_on_alert\":0}",
        "{\"email_to\":\"nope\"}", "{\"description\":7}", "[]", "nope" };
    for (size_t i = 0; i < sizeof pbad2 / sizeof *pbad2; i++) CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", pbad2[i]) == 400);
    CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", "{\"colour\":1}") == 400 && body_has("invalid webhook settings"));
    CHECK(call(HTTP_PATCH, "/api/webhooks/zz", "", "{}") == 400 && body_has("invalid id"));
    CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "a=1", "{}") == 404);
    CHECK(call(HTTP_PATCH, "/api/webhooks/", "", "{}") == 404);
    CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", "{}") == 503);
    CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", "{\"description\":\"d\",\"alert_on_hit\":true,\"email_on_alert\":true,\"email_to\":\"\"}") == 503);
    CHECK(call(HTTP_PATCH, "/api/webhooks/" ID1, "", "{\"email_to\":\"soc@example.com\"}") == 503);
    /* auth still applies: no session → 401 */
    g_cookie[0] = 0;
    CHECK(call(HTTP_PUT, "/api/rules/" ID1, "", BASIC) == 401);
    http_resp_free(&g_resp);

    printf("rules_api_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
