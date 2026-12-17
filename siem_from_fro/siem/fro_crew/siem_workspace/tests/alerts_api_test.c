/* alerts_api_test.c — POST /api/alerts/delete body validation (alerts_del_parse), id lists and the groups pipeline/JSON (D48), no Mongo needed. OWNER: crew-3. */
#include "alerts_api.h"
#include <stdio.h>
#include <errno.h>
#include <string.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static alerts_del_def g_d;
/* NULL = accepted; otherwise the reason. JSON that does not parse returns "parse". */
static const char *v(const char *js) {
    static char why[96];
    json_doc *d = NULL;
    if (json_parse(js, strlen(js), &d) != 0) return "parse";
    const char *r = alerts_del_parse(json_root(d), &g_d);
    if (r) snprintf(why, sizeof why, "%s", r);
    json_free(d);
    return r ? why : NULL;
}

#define ID1 "0123456789abcdef01234567"
#define ID2 "fedcba9876543210fedcba98"

int main(void) {
    /* accepted */
    CHECK(v("{\"rules\":[\"" ID1 "\",\"" ID2 "\"]}") == NULL && g_d.nrules == 2 && !g_d.have_from && !g_d.have_to);
    CHECK(g_d.rules[0][0] == 0x01 && g_d.rules[1][11] == 0x98);
    CHECK(v("{\"from\":0}") == NULL && g_d.have_from && g_d.from == 0 && !g_d.nrules);
    CHECK(v("{\"to\":1700000000000}") == NULL && g_d.have_to && g_d.to == 1700000000000LL);
    CHECK(v("{\"rules\":[\"" ID1 "\"],\"from\":1,\"to\":2}") == NULL && g_d.nrules == 1 && g_d.from == 1 && g_d.to == 2);
    /* M13: {webhooks:[...]} reuses rules[] with by_webhook; XOR rules; from/to still combine */
    CHECK(v("{\"webhooks\":[\"" ID1 "\"]}") == NULL && g_d.nrules == 1 && g_d.by_webhook);
    CHECK(v("{\"rules\":[\"" ID1 "\"]}") == NULL && !g_d.by_webhook);
    CHECK(v("{\"webhooks\":[\"" ID1 "\"],\"from\":1}") == NULL && g_d.by_webhook && g_d.have_from);
    CHECK(v("{\"webhooks\":[\"" ID1 "\"],\"rules\":[\"" ID2 "\"]}") != NULL && strstr(v("{\"webhooks\":[\"" ID1 "\"],\"rules\":[\"" ID2 "\"]}"), "only one"));
    CHECK(v("{\"webhooks\":[]}") != NULL && v("{\"webhooks\":[\"zz\"]}") != NULL && v("{\"webhooks\":\"" ID1 "\"}") != NULL);
    CHECK(v("{}") != NULL && strstr(v("{}"), "webhooks"));
    {   /* 256 ids ok, 257 not */
        static char js[8192];
        size_t n = (size_t)snprintf(js, sizeof js, "{\"rules\":[");
        for (int i = 0; i < 257; i++) n += (size_t)snprintf(js + n, sizeof js - n, "%s\"" ID1 "\"", i ? "," : "");
        snprintf(js + n, sizeof js - n, "]}");
        CHECK(v(js) != NULL);
        char *last = strrchr(js, ',');
        snprintf(last, sizeof js - (size_t)(last - js), "]}");
        CHECK(v(js) == NULL && g_d.nrules == 256);
    }
    /* no filter: never a wipe-all; empty body */
    CHECK(v("{}") != NULL && v("") != NULL);
    CHECK(v("{\"rules\":[]}") != NULL);
    /* rules */
    CHECK(v("{\"rules\":\"" ID1 "\"}") != NULL && v("{\"rules\":[1]}") != NULL && v("{\"rules\":[null]}") != NULL);
    CHECK(v("{\"rules\":[\"0123456789abcdef0123456\"]}") != NULL && v("{\"rules\":[\"0123456789abcdef012345678\"]}") != NULL);
    CHECK(v("{\"rules\":[\"0123456789abcdef0123456g\"]}") != NULL);
    /* categories is gone (D48) */
    CHECK(v("{\"categories\":[\"network\"]}") != NULL && strstr(v("{\"categories\":[\"network\"]}"), "unknown"));
    /* id lists (GET /api/alerts?rules=) */
    {
        uint8_t ids[3][12];
        CHECK(alerts_parse_ids(ID1, 24, ids, 3) == 1 && ids[0][1] == 0x23);
        CHECK(alerts_parse_ids(ID1 "," ID2, 49, ids, 3) == 2 && ids[1][0] == 0xfe);
        CHECK(alerts_parse_ids(ID1 "," ID2 "," ID1 "," ID2, 99, ids, 3) == -EINVAL);   /* over max */
        CHECK(alerts_parse_ids("", 0, ids, 3) == -EINVAL && alerts_parse_ids(ID1 ",", 25, ids, 3) == -EINVAL);
        CHECK(alerts_parse_ids("," ID1, 25, ids, 3) == -EINVAL && alerts_parse_ids(ID1 ",," ID2, 50, ids, 3) == -EINVAL);
        CHECK(alerts_parse_ids(ID1, 23, ids, 3) == -EINVAL);
    }
    /* groups pipeline: $match (open alerts, D55; plus the range if any), $sort, $group, $lookup rules (current name, D51),
     * $set rule_name / webhook_name = current ?? fallback, $unset, $sort */
    {
        bson_t p;
        int64_t r[2] = { 5, 9 };
        int have[2] = { 0, 0 };
        bson_iter it;
        CHECK(alerts_build_groups(&p, r, have) == 0);
        CHECK(bson_find(p.b.p, p.b.len, "0.$match.status.$ne", &it) == 1 && bson_find(p.b.p, p.b.len, "0.$match.matched_at", &it) != 1);
        CHECK(bson_find(p.b.p, p.b.len, "1.$sort.matched_at", &it) == 1 && bson_find(p.b.p, p.b.len, "2.$group._id", &it) == 1);
        str_t s;
        CHECK(bson_find(p.b.p, p.b.len, "3.$lookup.from", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "rules"));
        CHECK(bson_find(p.b.p, p.b.len, "2.$group._id.k.$cond.0.$eq.0", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$kind"));
        CHECK(bson_find(p.b.p, p.b.len, "2.$group._id.id.$cond.1", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$webhook_id"));
        CHECK(bson_find(p.b.p, p.b.len, "2.$group._id.id.$cond.2", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$rule_id"));
        CHECK(bson_find(p.b.p, p.b.len, "3.$lookup.localField", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "_id.id"));
        CHECK(bson_find(p.b.p, p.b.len, "3.$lookup.foreignField", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "_id"));
        CHECK(bson_find(p.b.p, p.b.len, "3.$lookup.pipeline.0.$project.name", &it) == 1 && bson_find(p.b.p, p.b.len, "3.$lookup.pipeline.0.$project._id", &it) == 1 && bson_find(p.b.p, p.b.len, "3.$lookup.pipeline.1", &it) != 1);
        CHECK(bson_find(p.b.p, p.b.len, "4.$lookup.from", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "webhooks"));
        CHECK(bson_find(p.b.p, p.b.len, "4.$lookup.as", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "hook"));
        CHECK(bson_find(p.b.p, p.b.len, "5.$set.rule_name.$ifNull.0.$arrayElemAt.0", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$rule.name"));
        CHECK(bson_find(p.b.p, p.b.len, "5.$set.rule_name.$ifNull.1", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$rule_name"));
        CHECK(bson_find(p.b.p, p.b.len, "5.$set.webhook_name.$ifNull.0.$arrayElemAt.0", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "$hook.name"));
        CHECK(bson_find(p.b.p, p.b.len, "5.$set.webhook_name.$ifNull.1", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "Endpoint hit"));
        CHECK(bson_find(p.b.p, p.b.len, "6.$unset.0", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "rule"));
        CHECK(bson_find(p.b.p, p.b.len, "6.$unset.1", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && str_eq(s, "hook"));
        CHECK(bson_find(p.b.p, p.b.len, "7.$sort.last", &it) == 1 && bson_find(p.b.p, p.b.len, "8", &it) != 1);
        bson_free(&p);
        have[1] = 1;
        CHECK(alerts_build_groups(&p, r, have) == 0);
        CHECK(bson_find(p.b.p, p.b.len, "0.$match.matched_at.$lte", &it) == 1 && bson_find(p.b.p, p.b.len, "0.$match.matched_at.$gte", &it) != 1);
        CHECK(bson_find(p.b.p, p.b.len, "0.$match.status.$ne", &it) == 1);
        CHECK(bson_find(p.b.p, p.b.len, "3.$lookup.from", &it) == 1 && bson_find(p.b.p, p.b.len, "7.$sort.last", &it) == 1);
        bson_free(&p);
    }
    /* groups JSON shape */
    {
        bson_t d;
        buf_t out = { 0 };
        uint8_t oid[12];
        CHECK(bson_oid_from_hex(ID1, 24, oid) == 0);
        bson_init(&d);   /* M13: _id is {k, id} */
        bson_append_doc_begin(&d, "_id"); bson_append_cstr(&d, "k", "rule"); bson_append_oid(&d, "id", oid); bson_append_doc_end(&d);
        bson_append_utf8(&d, "rule_name", "a\"b", 3);
        bson_append_int32(&d, "count", 7);
        bson_append_datetime(&d, "last", 1700000000123LL);
        CHECK(bson_finish(&d) == 0);
        CHECK(alerts_group_json(&out, 1, d.b.p, d.b.len) == 0 && alerts_group_json(&out, 0, d.b.p, d.b.len) == 0);
        static const char W[] = "{\"kind\":\"rule\",\"rule_id\":\"" ID1 "\",\"rule_name\":\"a\\\"b\",\"webhook_id\":null,\"webhook_name\":null,\"count\":7,\"last\":1700000000123}";
        CHECK(out.len == 2 * (sizeof W - 1) + 1 && !memcmp(out.p, W, sizeof W - 1) && out.p[sizeof W - 1] == ',');
        buf_free(&out);
        bson_free(&d);
        bson_init(&d);   /* hit group: rule_id null, webhook_id, the webhook's name */
        bson_append_doc_begin(&d, "_id"); bson_append_cstr(&d, "k", "hit"); bson_append_oid(&d, "id", oid); bson_append_doc_end(&d);
        bson_append_cstr(&d, "rule_name", "Endpoint hit"); bson_append_cstr(&d, "webhook_name", "edge-1");
        bson_append_int64(&d, "count", 2);
        bson_append_datetime(&d, "last", 5);
        CHECK(bson_finish(&d) == 0 && alerts_group_json(&out, 1, d.b.p, d.b.len) == 0);
        static const char H[] = "{\"kind\":\"hit\",\"rule_id\":null,\"rule_name\":\"Endpoint hit\",\"webhook_id\":\"" ID1 "\",\"webhook_name\":\"edge-1\",\"count\":2,\"last\":5}";
        CHECK(out.len == sizeof H - 1 && !memcmp(out.p, H, sizeof H - 1));
        buf_free(&out);
        bson_free(&d);
        bson_init(&d);   /* unknown kind / plain oid _id (pre-M13 shape) → error */
        bson_append_doc_begin(&d, "_id"); bson_append_cstr(&d, "k", "x"); bson_append_oid(&d, "id", oid); bson_append_doc_end(&d);
        bson_append_int32(&d, "count", 1);
        CHECK(bson_finish(&d) == 0 && alerts_group_json(&out, 1, d.b.p, d.b.len) == -EBADMSG);
        bson_free(&d);
        bson_init(&d);
        bson_append_oid(&d, "_id", oid);
        bson_append_int32(&d, "count", 1);
        CHECK(bson_finish(&d) == 0 && alerts_group_json(&out, 1, d.b.p, d.b.len) == -EBADMSG);
        buf_free(&out);
        bson_free(&d);
    }
    {   /* D62 alerts_email_json: delivery fields, each only when set */
        buf_t out = { 0 };
#define EQ(s) (out.len == sizeof(s) - 1 && !memcmp(out.p, s, sizeof(s) - 1))
        str_t none = { "", 0 }, e = { "421 busy", 8 };
        CHECK(alerts_email_json(&out, 0, 0, 0, none) == 0 && out.len == 0);
        CHECK(alerts_email_json(&out, 1, 1765813168123LL, 2, e) == 0 &&
              EQ(",\"email_at\":\"2025-12-15T15:39:28.123Z\",\"email_attempts\":2,\"email_err\":\"421 busy\""));
        out.len = 0;
        CHECK(alerts_email_json(&out, 1, 0, 0, none) == 0 && EQ(",\"email_at\":\"1970-01-01T00:00:00.000Z\""));
        out.len = 0;
        CHECK(alerts_email_json(&out, 1, -1, 0, none) == 0 && EQ(",\"email_at\":\"1969-12-31T23:59:59.999Z\""));
        out.len = 0;
        CHECK(alerts_email_json(&out, 1, 253402300800000LL, -3, none) == 0 && out.len == 0);   /* year 10000, bad count */
        CHECK(alerts_email_json(&out, 1, INT64_MIN, 0, none) == 0 && out.len == 0);
        CHECK(alerts_email_json(&out, 0, 5, 1, none) == 0 && EQ(",\"email_attempts\":1"));
        out.len = 0;
        str_t q = { "a\"b\n", 4 };
        CHECK(alerts_email_json(&out, 0, 0, 0, q) == 0 && EQ(",\"email_err\":\"a\\\"b\\n\""));
        out.len = 0;
        static char big[400];   /* 255 x 'x', then a 2-byte code point straddling the cap → cut before it */
        memset(big, 'x', sizeof big);
        big[255] = (char)0xC3; big[256] = (char)0xA9;
        str_t bs = { big, sizeof big };
        CHECK(alerts_email_json(&out, 0, 0, 0, bs) == 0 && out.len == 14 + 255 + 1 && out.p[out.len - 2] == 'x');
        out.len = 0;
        str_t bad = { NULL, 3 };
        CHECK(alerts_email_json(&out, 0, 0, 0, bad) == -EINVAL && alerts_email_json(NULL, 0, 0, 0, none) == -EINVAL);
#undef EQ
        buf_free(&out);
    }
    /* range */
    CHECK(v("{\"from\":2,\"to\":2}") != NULL && v("{\"from\":3,\"to\":2}") != NULL);
    CHECK(v("{\"from\":-1}") != NULL && v("{\"to\":1.5}") != NULL && v("{\"from\":\"1\"}") != NULL);
    CHECK(v("{\"from\":null}") != NULL && v("{\"to\":4000000000000001}") != NULL && v("{\"to\":1e300}") != NULL);
    /* shape */
    CHECK(v("{\"from\":1,\"x\":1}") != NULL && strstr(v("{\"from\":1,\"x\":1}"), "unknown"));
    CHECK(v("[]") != NULL && v("1") != NULL && v("null") != NULL);
    printf("alerts_api_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail != 0;
}
