/* alerts_close_test.c — M10 (D52-D55): closure validation, the close update doc, closure JSON, the archive list filter and
 * the close/list routes through router_dispatch with a real session and no DB (validation answers before Mongo). OWNER: crew-2. */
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

#define ID1 "0123456789abcdef01234567"
#define ID2 "fedcba9876543210fedcba98"
#define REQ "\"closed_by_kind\":\"analyst\",\"closed_by\":\"sam\",\"disposition\":\"benign\",\"reasoning\":\"scanner\""
#define MIN "{" REQ "}"

static alerts_closure g_c;
static alerts_close_def g_q;
static char g_why[160];
/* NULL = accepted, "parse" = not JSON, else the 400 message. */
static const char *pc(const char *js) {
    static json_doc *d;   /* kept until the next call: g_c points into it */
    json_free(d);
    d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return "parse";
    const char *r = alerts_closure_parse(json_root(d), &g_c);
    if (r) snprintf(g_why, sizeof g_why, "%s", r);
    return r ? g_why : NULL;
}
static const char *pb(const char *js) {
    static json_doc *d;   /* kept until the next call: g_q points into it */
    json_free(d);
    d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return "parse";
    const char *r = alerts_close_parse(json_root(d), &g_q);
    if (r) snprintf(g_why, sizeof g_why, "%s", r);
    return r ? g_why : NULL;
}
/* top-level element whose key is exactly k (bson_find splits on dots). */
static int top(const bson_t *d, const char *k, bson_iter *it) {
    if (bson_iter_init(it, d->b.p, d->b.len) != 0) return -1;
    int r;
    while ((r = bson_iter_next(it)) == 1) if (!strcmp(it->key, k)) return 1;
    return r;
}
static int is(const char *got, const char *want) { return got && !strcmp(got, want); }

/* {REQ, <extra>} with a string field of n 'x' bytes: `"key":"xxx"`. */
static char g_js[20000];
static const char *with_len(const char *key, size_t n) {
    size_t o = (size_t)snprintf(g_js, sizeof g_js, "{" REQ ",\"%s\":\"", key);
    if (!strcmp(key, "closed_by") || !strcmp(key, "reasoning"))   /* replace the required one: drop it from REQ */
        o = (size_t)snprintf(g_js, sizeof g_js, "{\"closed_by_kind\":\"analyst\",\"disposition\":\"benign\",%s,\"%s\":\"",
                             !strcmp(key, "closed_by") ? "\"reasoning\":\"r\"" : "\"closed_by\":\"b\"", key);
    memset(g_js + o, 'x', n);
    snprintf(g_js + o + n, sizeof g_js - o - n, "\"}");
    return g_js;
}

static int list(const char *q, alerts_list_def *d, bson_t *f, bson_t *s) {
    memset(d, 0, sizeof *d);
    bson_init(f);
    bson_init(s);
    for (size_t i = 0, n = strlen(q); i < n; ) {
        size_t e = i;
        while (e < n && q[e] != '&') e++;
        if (alerts_list_param(q + i, e - i, d) != 0) return -EINVAL;
        i = e + 1;
    }
    int rc = alerts_list_filter(f, s, d);
    if (rc == 0) rc = bson_finish(f);
    if (rc == 0) rc = bson_finish(s);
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
    /* closure: accepted */
    CHECK(pc(MIN) == NULL && g_c.seen == 15u && g_c.conf == -1 && str_eq(g_c.by, "sam"));
    CHECK(pc("{" REQ ",\"severity\":\"high\",\"actions_taken\":\"\",\"iocs\":[\"1.2.3.4\",\"evil.example\"],\"ticket_ref\":\"INC-1\"}") == NULL &&
          g_c.niocs == 2 && str_eq(g_c.iocs[1], "evil.example") && g_c.actions.n == 0);
    CHECK(pc("{\"closed_by_kind\":\"ai\",\"closed_by\":\"triage-bot/model-x\",\"disposition\":\"true_positive\",\"reasoning\":\"r\","
             "\"ai_confidence\":100}") == NULL && g_c.conf == 100);
    CHECK(pc("{\"closed_by_kind\":\"ai\",\"closed_by\":\"b\",\"disposition\":\"other\",\"reasoning\":\"r\",\"ai_confidence\":0,\"iocs\":[]}") == NULL &&
          g_c.conf == 0 && g_c.niocs == 0);
    CHECK(pc(with_len("closed_by", 128)) == NULL && pc(with_len("reasoning", 8192)) == NULL);
    CHECK(pc(with_len("actions_taken", 4096)) == NULL && pc(with_len("ticket_ref", 256)) == NULL);
    CHECK(is(pc("{" REQ ",\"reasoning\":\"x\"}"), "parse"));   /* json.c refuses duplicate keys before the closure parser */
    /* closure: rejected, one per branch */
    CHECK(is(pc("[]"), "closure must be a JSON object") && is(pc("\"x\""), "closure must be a JSON object"));
    CHECK(is(pc("{" REQ ",\"note\":1}"), "unknown closure field"));
    CHECK(is(pc("{" REQ ",\"closed_at\":1700000000000}"), "closed_at is set by the server"));
    /* D63: every closure field is optional; closed_by_kind defaults to "analyst", absent fields are not seen */
    CHECK(pc("{\"closed_by\":\"b\",\"disposition\":\"benign\",\"reasoning\":\"r\"}") == NULL && str_eq(g_c.kind, "analyst"));
    CHECK(pc("{\"closed_by_kind\":\"ai\",\"closed_by\":\"b\",\"disposition\":\"benign\"}") == NULL && str_eq(g_c.kind, "ai") && g_c.reasoning.n == 0);
    CHECK(pc("{}") == NULL && str_eq(g_c.kind, "analyst") && g_c.by.n == 0 && g_c.disp.n == 0);
    CHECK(alerts_closure_parse(NULL, &g_c) == NULL && str_eq(g_c.kind, "analyst"));
    CHECK(is(pc("{\"ai_confidence\":5}"), "ai_confidence is only allowed when closed_by_kind is \"ai\""));   /* default kind is analyst */
    CHECK(is(pc("{\"closed_by_kind\":\"robot\"}"), "closed_by_kind must be \"analyst\" or \"ai\""));
    CHECK(is(pc("{\"closed_by_kind\":1}"), "closed_by_kind must be \"analyst\" or \"ai\""));
    CHECK(is(pc("{\"closed_by_kind\":\"AI\"}"), "closed_by_kind must be \"analyst\" or \"ai\""));
    CHECK(is(pc(with_len("closed_by", 129)), "closed_by must be a string of 1-128 bytes"));
    CHECK(is(pc(with_len("closed_by", 0)), "closed_by must be a string of 1-128 bytes"));
    CHECK(is(pc("{\"closed_by\":null}"), "closed_by must be a string of 1-128 bytes"));
    CHECK(is(pc("{\"disposition\":\"maybe\"}"), "disposition must be one of true_positive, false_positive, benign, duplicate, test, other"));
    CHECK(is(pc("{\"disposition\":[\"benign\"]}"), "disposition must be one of true_positive, false_positive, benign, duplicate, test, other"));
    CHECK(is(pc(with_len("reasoning", 8193)), "reasoning must be a string of 1-8192 bytes"));
    CHECK(is(pc(with_len("reasoning", 0)), "reasoning must be a string of 1-8192 bytes"));
    CHECK(is(pc("{\"reasoning\":\"a\\u0000b\"}"), "reasoning must be a string of 1-8192 bytes"));   /* NUL */
    CHECK(is(pc("{\"severity\":\"urgent\"}"), "severity must be one of informational, low, medium, high, critical"));
    CHECK(is(pc("{\"severity\":\"\"}"), "severity must be one of informational, low, medium, high, critical"));
    CHECK(is(pc(with_len("actions_taken", 4097)), "actions_taken must be a string of at most 4096 bytes"));
    CHECK(is(pc("{\"actions_taken\":5}"), "actions_taken must be a string of at most 4096 bytes"));
    CHECK(is(pc(with_len("ticket_ref", 257)), "ticket_ref must be a string of at most 256 bytes"));
    CHECK(is(pc("{\"iocs\":\"1.2.3.4\"}"), "iocs must be an array of at most 64 strings"));
    CHECK(is(pc("{\"iocs\":[\"a\",\"\"]}"), "each ioc must be a string of 1-512 bytes"));
    CHECK(is(pc("{\"iocs\":[\"a\",7]}"), "each ioc must be a string of 1-512 bytes"));
    {   /* 64 iocs ok, 65 not; an ioc of 512 ok, 513 not */
        size_t o = (size_t)snprintf(g_js, sizeof g_js, "{" REQ ",\"iocs\":[");
        for (int i = 0; i < 65; i++) o += (size_t)snprintf(g_js + o, sizeof g_js - o, "%s\"i\"", i ? "," : "");
        snprintf(g_js + o, sizeof g_js - o, "]}");
        CHECK(is(pc(g_js), "iocs must be an array of at most 64 strings"));
        char *last = strrchr(g_js, ',');
        snprintf(last, sizeof g_js - (size_t)(last - g_js), "]}");
        CHECK(pc(g_js) == NULL && g_c.niocs == 64);
        for (size_t n = 512; n <= 513; n++) {
            o = (size_t)snprintf(g_js, sizeof g_js, "{" REQ ",\"iocs\":[\"");
            memset(g_js + o, 'a', n);
            snprintf(g_js + o + n, sizeof g_js - o - n, "\"]}");
            CHECK(n == 512 ? pc(g_js) == NULL : is(pc(g_js), "each ioc must be a string of 1-512 bytes"));
        }
    }
    static const char *const badconf[] = { "101", "-1", "1.5", "\"5\"", "true", "1e300" };
    for (size_t i = 0; i < sizeof badconf / sizeof *badconf; i++) {
        snprintf(g_js, sizeof g_js, "{\"closed_by_kind\":\"ai\",\"ai_confidence\":%s}", badconf[i]);
        CHECK(is(pc(g_js), "ai_confidence must be an integer 0-100"));
    }
    CHECK(is(pc("{" REQ ",\"ai_confidence\":50}"), "ai_confidence is only allowed when closed_by_kind is \"ai\""));
    CHECK(is(pc("{\"reasoning\":\"\xff\"}"), "parse"));   /* invalid UTF-8 never reaches the parser (router test: 400 invalid JSON) */

    /* bulk body */
    CHECK(pb("{\"ids\":[\"" ID1 "\",\"" ID2 "\"],\"closure\":" MIN "}") == NULL && g_q.n == 2 && !g_q.by_rule && g_q.ids[1][0] == 0xfe);
    CHECK(pb("{\"closure\":" MIN ",\"rules\":[\"" ID2 "\"]}") == NULL && g_q.n == 1 && g_q.by_rule && str_eq(g_q.c.disp, "benign"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"rules\":[\"" ID1 "\"],\"closure\":" MIN "}"), "need exactly one of ids, rules or webhooks"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"webhooks\":[\"" ID1 "\"]}"), "need exactly one of ids, rules or webhooks"));
    CHECK(is(pb("{\"rules\":[\"" ID1 "\"],\"webhooks\":[\"" ID1 "\"]}"), "need exactly one of ids, rules or webhooks"));
    CHECK(pb("{\"webhooks\":[\"" ID2 "\"]}") == NULL && g_q.n == 1 && g_q.by_webhook && !g_q.by_rule && str_eq(g_q.c.kind, "analyst"));
    CHECK(is(pb("{\"webhooks\":[]}"), "webhooks must be 1-256 webhook ids"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"ids\":[\"" ID1 "\"],\"closure\":" MIN "}"), "parse"));
    CHECK(is(pb("{\"closure\":" MIN "}"), "need exactly one of ids, rules or webhooks"));
    CHECK(pb("{\"ids\":[\"" ID1 "\"]}") == NULL && g_q.n == 1 && str_eq(g_q.c.kind, "analyst"));   /* D63: closure optional */
    CHECK(is(pb("{\"ids\":[],\"closure\":" MIN "}"), "ids must be 1-1000 alert ids"));
    CHECK(is(pb("{\"ids\":[\"nope\"],\"closure\":" MIN "}"), "ids must be 1-1000 alert ids"));
    CHECK(is(pb("{\"rules\":\"" ID1 "\",\"closure\":" MIN "}"), "rules must be 1-256 rule ids"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"closure\":" MIN ",\"from\":1}"), "unknown field"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"closure\":" MIN ",\"closure\":" MIN "}"), "parse"));
    CHECK(is(pb("{\"ids\":[\"" ID1 "\"],\"closure\":{" REQ ",\"closed_at\":1}}"), "closed_at is set by the server"));
    CHECK(is(pb("[]"), "expected JSON object"));
    {   /* 1000 ids ok, 1001 not; 257 rules not */
        static char js[40000];
        size_t o = (size_t)snprintf(js, sizeof js, "{\"closure\":" MIN ",\"ids\":[");
        for (int i = 0; i < 1001; i++) o += (size_t)snprintf(js + o, sizeof js - o, "%s\"" ID1 "\"", i ? "," : "");
        snprintf(js + o, sizeof js - o, "]}");
        CHECK(is(pb(js), "ids must be 1-1000 alert ids"));
        char *last = strrchr(js, ',');
        snprintf(last, sizeof js - (size_t)(last - js), "]}");
        CHECK(pb(js) == NULL && g_q.n == 1000);
        o = (size_t)snprintf(js, sizeof js, "{\"closure\":" MIN ",\"rules\":[");
        for (int i = 0; i < 257; i++) o += (size_t)snprintf(js + o, sizeof js - o, "%s\"" ID1 "\"", i ? "," : "");
        snprintf(js + o, sizeof js - o, "]}");
        CHECK(is(pb(js), "rules must be 1-256 rule ids"));
    }

    /* update doc + closure JSON round trip */
    {
        bson_t u;
        bson_iter it;
        str_t s;
        int64_t x = 0;
        CHECK(pc("{\"closed_by_kind\":\"ai\",\"closed_by\":\"bot\",\"disposition\":\"test\",\"reasoning\":\"line1\\nq\\\"\","
                 "\"iocs\":[\"a\",\"b\"],\"ai_confidence\":7}") == NULL);
        CHECK(alerts_closure_update(&u, &g_c, 1700000000123LL) == 0);
        CHECK(bson_find(u.b.p, u.b.len, "$set.status", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "closed"));
        CHECK(bson_find(u.b.p, u.b.len, "$set.closure.closed_at", &it) == 1 && bson_iter_datetime(&it, &x) == 0 && x == 1700000000123LL);
        CHECK(bson_find(u.b.p, u.b.len, "$set.closure.severity", &it) == 0 && bson_find(u.b.p, u.b.len, "$set.closure.ticket_ref", &it) == 0);
        const uint8_t *cd;
        size_t cl;
        CHECK(bson_find(u.b.p, u.b.len, "$set.closure", &it) == 1 && bson_iter_doc(&it, &cd, &cl) == 0);
        buf_t out = { 0 };
        CHECK(alerts_closure_json(&out, cd, cl) == 0);
        static const char W[] = "{\"closed_by_kind\":\"ai\",\"closed_by\":\"bot\",\"disposition\":\"test\",\"reasoning\":\"line1\\nq\\\"\","
                                "\"iocs\":[\"a\",\"b\"],\"ai_confidence\":7,\"closed_at\":1700000000123}";
        if (!(out.len == sizeof W - 1 && !memcmp(out.p, W, out.len))) fprintf(stderr, "got %.*s\n", (int)out.len, (const char *)out.p);
        CHECK(out.len == sizeof W - 1 && !memcmp(out.p, W, out.len));
        buf_free(&out);
        bson_free(&u);
        bson_t b;   /* a stored doc with an unexpected type is refused, not rendered */
        bson_init(&b);
        bson_append_bool(&b, "x", 1);
        CHECK(bson_finish(&b) == 0 && alerts_closure_json(&out, b.b.p, b.b.len) == -EBADMSG);
        buf_free(&out);
        bson_free(&b);
    }

    /* list filters */
    {
        alerts_list_def d;
        bson_t f, s;
        bson_iter it;
        str_t v;
        CHECK(list("", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "status.$ne", &it) == 1 && bson_find(s.b.p, s.b.len, "matched_at", &it) == 1);
        bson_free(&f); bson_free(&s);
        CHECK(list("status=open", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "status.$ne", &it) == 1);
        bson_free(&f); bson_free(&s);
        CHECK(list("status=all", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "status", &it) == 0 && bson_find(s.b.p, s.b.len, "matched_at", &it) == 1);
        bson_free(&f); bson_free(&s);
        CHECK(list("status=closed&disposition=false_positive&closed_by_kind=ai&from=5&to=9", &d, &f, &s) == 0);
        CHECK(bson_find(f.b.p, f.b.len, "status", &it) == 1 && bson_iter_utf8(&it, &v) == 0 && str_eq(v, "closed"));
        CHECK(top(&f, "closure.disposition", &it) == 1 && bson_iter_utf8(&it, &v) == 0 && str_eq(v, "false_positive"));
        CHECK(top(&f, "closure.closed_by_kind", &it) == 1);
        CHECK(top(&f, "closure.closed_at", &it) == 1 && it.type == BSON_T_DOC);
        CHECK(top(&s, "closure.closed_at", &it) == 1 && bson_find(s.b.p, s.b.len, "matched_at", &it) == 0);
        bson_free(&f); bson_free(&s);
        CHECK(list("status=closed&to=9", &d, &f, &s) == 0 && d.r[1] == 9 && top(&f, "closure.closed_at", &it) == 1 && bson_find(it.val, it.val_len, "$lte", &it) == 1);
        bson_free(&f); bson_free(&s);
        static const char *const bad[] = { "status=", "status=closedx", "status=open&status=open", "disposition=benign",
            "status=all&from=1", "status=open&closed_by_kind=ai", "status=closed&disposition=meh", "status=closed&closed_by_kind=human",
            "status=closed&from=9&to=9", "status=closed&from=x", "status=closed&to=99999999999999999", "colour=red" };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            CHECK(list(bad[i], &d, &f, &s) == -EINVAL);
            bson_free(&f); bson_free(&s);
        }
        /* M13 kind= filter: hit → kind:"hit", rule → kind:{$ne:"hit"} (pre-M13 alerts have no kind); any status */
        CHECK(list("kind=hit", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "kind", &it) == 1 && bson_iter_utf8(&it, &v) == 0 && str_eq(v, "hit"));
        bson_free(&f); bson_free(&s);
        CHECK(list("status=open&kind=rule", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "kind.$ne", &it) == 1 && bson_iter_utf8(&it, &v) == 0 && str_eq(v, "hit"));
        bson_free(&f); bson_free(&s);
        CHECK(list("status=closed&kind=hit&disposition=benign", &d, &f, &s) == 0 && bson_find(f.b.p, f.b.len, "kind", &it) == 1);
        bson_free(&f); bson_free(&s);
        static const char *const badk[] = { "kind=", "kind=x", "kind=hits", "kind=hit&kind=hit", "kind=HIT" };
        for (size_t i = 0; i < sizeof badk / sizeof *badk; i++) {
            CHECK(list(badk[i], &d, &f, &s) == -EINVAL);
            bson_free(&f); bson_free(&s);
        }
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
    static const char ONE[] = "/api/alerts/" ID1 "/close";
    static const char BULK[] = "{\"ids\":[\"" ID1 "\"],\"closure\":" MIN "}";
    /* single close: bad paths → the not_found body */
    CHECK(call(HTTP_POST, "/api/alerts/zzz/close", "", MIN) == 404 && body_is(NF));
    CHECK(call(HTTP_POST, "/api/alerts/" ID1, "", MIN) == 404 && body_is(NF));
    CHECK(call(HTTP_POST, "/api/alerts/" ID1 "/closed", "", MIN) == 404 && body_is(NF));
    CHECK(call(HTTP_POST, "/api/alerts/" ID1 "0/close", "", MIN) == 404 && body_is(NF));
    CHECK(call(HTTP_POST, "/api/alerts/", "", MIN) == 404 && body_is(NF));
    CHECK(call(HTTP_POST, ONE, "a=1", MIN) == 404 && body_is(NF));
    /* single close: 400 bodies */
    CHECK(call(HTTP_POST, ONE, "", "") == 503);   /* D63: no body = default closure → reaches the DB */
    CHECK(call(HTTP_POST, ONE, "", "{}") == 503);
    CHECK(call(HTTP_POST, ONE, "", "{") == 400 && body_has("invalid JSON"));
    CHECK(call(HTTP_POST, ONE, "", "{\"reasoning\":\"\xc3\x28\"}") == 400 && body_has("invalid JSON"));   /* invalid UTF-8 */
    CHECK(call(HTTP_POST, ONE, "", "{" REQ ",\"closed_at\":1}") == 400 && body_has("\"error\":\"bad_request\"") &&
          body_has("closed_at is set by the server"));
    CHECK(call(HTTP_POST, ONE, "", "{" REQ ",\"ai_confidence\":9}") == 400 && body_has("ai_confidence is only allowed"));
    CHECK(call(HTTP_POST, ONE, "", "{" REQ ",\"x\":1}") == 400 && body_has("unknown closure field"));
    CHECK(call(HTTP_POST, ONE, "", BULK) == 400 && body_has("unknown closure field"));   /* bulk shape on the single path */
    CHECK(call(HTTP_POST, ONE, "", MIN) == 503);                                        /* valid → reaches the DB */
    /* bulk close: exact route wins over the {id}/close prefix */
    CHECK(call(HTTP_POST, "/api/alerts/close", "", MIN) == 400 && body_has("unknown field"));
    CHECK(call(HTTP_POST, "/api/alerts/close", "", "{\"closure\":" MIN "}") == 400 && body_has("need exactly one of ids, rules or webhooks"));
    CHECK(call(HTTP_POST, "/api/alerts/close", "x=1", BULK) == 400 && body_has("unexpected query"));
    CHECK(call(HTTP_POST, "/api/alerts/close", "", BULK) == 503);
    CHECK(call(HTTP_POST, "/api/alerts/delete", "", "{}") == 400 && body_has("need rules, webhooks, from or to"));   /* still delete */
    CHECK(call(HTTP_DELETE, "/api/alerts/" ID1, "", "") == 503);
    /* list */
    CHECK(call(HTTP_GET, "/api/alerts", "status=closed&disposition=benign&closed_by_kind=analyst&from=1&to=2", "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts", "status=all&all=1&limit=5", "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts", "disposition=benign", "") == 400 && body_has("invalid query"));
    CHECK(call(HTTP_GET, "/api/alerts", "status=archived", "") == 400 && body_has("invalid query"));
    CHECK(call(HTTP_GET, "/api/events", "status=open", "") == 400);   /* archive keys are alerts-only */
    CHECK(call(HTTP_GET, "/api/alerts/groups", "", "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts", "kind=hit&webhook_id=" ID1, "") == 503);   /* M13 filters reach the DB */
    CHECK(call(HTTP_GET, "/api/alerts", "webhook_id=" ID1, "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts", "status=open&kind=rule", "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts", "kind=x", "") == 400);
    CHECK(call(HTTP_GET, "/api/alerts", "webhook_id=zz", "") == 400);
    CHECK(call(HTTP_GET, "/api/events", "webhook_id=" ID1, "") == 400);   /* the alias is alerts-only */
    CHECK(call(HTTP_POST, "/api/alerts/close", "", "{\"webhooks\":[\"" ID1 "\"]}") == 503);
    CHECK(call(HTTP_POST, "/api/alerts/close", "", "{\"webhooks\":[\"zz\"]}") == 400);
    /* D66 GET /api/alerts/{id}: validation before the DB; the exact /groups route still wins */
    CHECK(call(HTTP_GET, "/api/alerts/" ID1, "", "") == 503);
    CHECK(call(HTTP_GET, "/api/alerts/groups", "", "") == 503 && !body_has("invalid id"));
    CHECK(call(HTTP_GET, "/api/alerts/zz", "", "") == 400 && body_has("invalid id"));
    CHECK(call(HTTP_GET, "/api/alerts/" ID1 "00", "", "") == 400 && body_has("invalid id"));
    CHECK(call(HTTP_GET, "/api/alerts/0123456789abcdef0123456g", "", "") == 400);
    CHECK(call(HTTP_GET, "/api/alerts/" ID1, "x=1", "") == 400 && body_has("unexpected query"));
    CHECK(call(HTTP_GET, "/api/alerts/" ID1 "/close", "", "") == 404);
    CHECK(call(HTTP_GET, "/api/alerts/", "", "") == 404);
    /* no session → 401 */
    g_cookie[0] = 0;
    CHECK(call(HTTP_POST, ONE, "", MIN) == 401);
    CHECK(call(HTTP_POST, "/api/alerts/close", "", BULK) == 401);
    CHECK(call(HTTP_GET, "/api/alerts", "status=closed", "") == 401);
    CHECK(call(HTTP_GET, "/api/alerts/" ID1, "", "") == 401);
    http_resp_free(&g_resp);

    printf("alerts_close_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
