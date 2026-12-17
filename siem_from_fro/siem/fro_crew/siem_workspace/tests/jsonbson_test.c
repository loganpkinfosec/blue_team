/* jsonbson_test.c — run via: make -f tests/Makefile.mongo test */
#include "jsonbson.h"
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* parse s, convert under key "v" in a root doc; returns finished doc in *d, skipped in *sk */
static json_doc *conv(const char *s, bson_t *d, size_t *sk, int *rcp) {
    json_doc *j = NULL;
    int rc = json_parse(s, strlen(s), &j);
    if (rc) { fprintf(stderr, "parse fail %d: %.60s\n", rc, s); fails++; return NULL; }
    bson_init(d); *sk = 0;
    *rcp = json_to_bson_append(d, "v", json_root(j), sk);
    if (*rcp == 0) *rcp = bson_finish(d);
    return j;
}

static int sem_eq(const json_val *a, const json_val *b) {
    if (json_typeof(a) != json_typeof(b)) return 0;
    switch (json_typeof(a)) {
    case JSON_NULL: return 1;
    case JSON_BOOL: return a->b == b->b;
    case JSON_NUM: return a->u.num == b->u.num;
    case JSON_STR: return a->len == b->len && memcmp(a->u.str, b->u.str, a->len) == 0;
    case JSON_ARR:
        if (a->len != b->len) return 0;
        for (size_t i = 0; i < a->len; i++) if (!sem_eq(&a->u.items[i], &b->u.items[i])) return 0;
        return 1;
    default:
        if (a->len != b->len) return 0;
        for (size_t i = 0; i < a->len; i++) {
            const json_val *x = &a->u.items[i], *y = &b->u.items[i];
            if (x->klen != y->klen || memcmp(x->key, y->key, x->klen)) return 0;
            if (!sem_eq(x, y)) return 0;
        }
        return 1;
    }
}

static void roundtrip(const char *s) {
    bson_t d; size_t sk; int rc;
    json_doc *j = conv(s, &d, &sk, &rc);
    if (!j) return;
    CHECK(rc == 0); CHECK(sk == 0);
    if (rc == 0) {
        CHECK(bson_validate(bson_data(&d), bson_len(&d)) == 0);
        buf_t out = {0};
        CHECK(bson_to_json(&out, bson_data(&d), bson_len(&d)) == 0);
        json_doc *j2 = NULL;
        int pr = out.len ? json_parse((const char *)out.p, out.len, &j2) : -1;
        CHECK(pr == 0);
        if (pr == 0) {
            const json_val *got = json_obj_get(json_root(j2), "v");
            CHECK(got && sem_eq(json_root(j), got));
            if (!got || !sem_eq(json_root(j), got)) fprintf(stderr, "  corpus: %.80s\n  out: %.*s\n", s, (int)out.len, out.p);
        }
        json_free(j2); buf_free(&out);
    }
    bson_free(&d); json_free(j);
}

static void types(void) {
    bson_t d; size_t sk; int rc; bson_iter it;
    json_doc *j = conv("{\"s\":\"h\\u00e9\\u0000x\",\"t\":true,\"f\":false,\"n\":null,\"i\":-42,"
                       "\"d\":2.5,\"a\":[1,\"x\",[]],\"o\":{}}", &d, &sk, &rc);
    CHECK(j && rc == 0 && sk == 0);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.s", &it) == 1 && it.type == BSON_T_UTF8);
    str_t s; CHECK(bson_iter_utf8(&it, &s) == 0 && s.n == 5 && s.p[3] == 0 && s.p[4] == 'x');
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.t", &it) == 1 && it.type == BSON_T_BOOL);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.n", &it) == 1 && it.type == BSON_T_NULL);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.i", &it) == 1 && it.type == BSON_T_INT64);
    int64_t i64 = 0; CHECK(bson_iter_int64(&it, &i64) == 0 && i64 == -42);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.d", &it) == 1 && it.type == BSON_T_DOUBLE);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.a", &it) == 1 && it.type == BSON_T_ARRAY);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.a.1", &it) == 1 && it.type == BSON_T_UTF8);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.a.2", &it) == 1 && it.type == BSON_T_ARRAY);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.o", &it) == 1 && it.type == BSON_T_DOC);
    bson_free(&d); json_free(j);
}

static void numbers(void) {
    struct { const char *js; int type; } c[] = {
        {"0", BSON_T_INT64}, {"-0.0", BSON_T_INT64}, {"-0", BSON_T_INT64}, {"1.0", BSON_T_INT64},
        {"9007199254740992", BSON_T_INT64},       /* 2^53 */
        {"-9007199254740992", BSON_T_INT64},
        {"9007199254740993", BSON_T_INT64},       /* parses to 2^53 as double → int64 */
        {"9007199254740994", BSON_T_DOUBLE},      /* 2^53+2 > 2^53 */
        {"1e300", BSON_T_DOUBLE}, {"-1e300", BSON_T_DOUBLE}, {"1.5", BSON_T_DOUBLE},
        {"1e18", BSON_T_DOUBLE}, {"5e-324", BSON_T_DOUBLE}, {"1e2", BSON_T_INT64},
    };
    for (size_t k = 0; k < sizeof c / sizeof *c; k++) {
        bson_t d; size_t sk; int rc; bson_iter it;
        json_doc *j = conv(c[k].js, &d, &sk, &rc);
        CHECK(j && rc == 0);
        if (j && rc == 0) {
            CHECK(bson_find(bson_data(&d), bson_len(&d), "v", &it) == 1);
            if (it.type != c[k].type) fprintf(stderr, "  number %s: type %d want %d\n", c[k].js, it.type, c[k].type);
            CHECK(it.type == c[k].type);
        }
        bson_free(&d); json_free(j);
    }
}

static void keys(void) {
    bson_t d; size_t sk; int rc; bson_iter it;
    json_doc *j = conv("{\"\":1,\"$ne\":2,\"a.b\":3,\"ok\":4,\"$\":5,\".\":6,\"n\":{\"$x\":1,\"y.z\":2,\"k\":[{\"$a\":1,\"b\":2}]},"
                       "\"a\\u0000b\":7}", &d, &sk, &rc);
    CHECK(j && rc == 0);
    CHECK(sk == 9);   /* "", $ne, a.b, $, ., $x, y.z, $a, a\0b */
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.ok", &it) == 1);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.n.k.0.b", &it) == 1);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "v.n.k.0.$a", &it) != 1);
    bson_free(&d); json_free(j);
}

static void deep(int n, int expect_rc_ok) {
    char *s = malloc((size_t)n * 12 + 16), *p = s;
    for (int i = 0; i < n; i++) { if (i & 1) { memcpy(p, "{\"k\":", 5); p += 5; } else *p++ = '['; }
    *p++ = '1';
    for (int i = n - 1; i >= 0; i--) *p++ = (i & 1) ? '}' : ']';
    *p = 0;
    bson_t d; size_t sk; int rc; json_doc *j = conv(s, &d, &sk, &rc);
    CHECK(j != NULL);
    if (j) {
        if (expect_rc_ok) {
            CHECK(rc == 0);
            if (rc == 0) {
                CHECK(bson_validate(bson_data(&d), bson_len(&d)) == 0);
                buf_t out = {0};
                CHECK(bson_to_json(&out, bson_data(&d), bson_len(&d)) == 0);
                buf_free(&out);
            }
        }
        bson_free(&d); json_free(j);
    }
    free(s);
}

int main(void) {
    types(); numbers(); keys();
    for (int n = 1; n <= 20; n++) deep(n, 1);
    deep(40, 1);
    deep(63, 1);   /* + the "v" wrapper: 64 nested levels in BSON */
    deep(64, 0);   /* may exceed BSON reader depth with wrapper; only must not crash */
    const char *corpus[] = {
        "null", "true", "false", "0", "-1", "3.14159", "1e300", "-0.0", "9007199254740993", "\"\"", "\"a\\n\\\"b\\u00e9\\ud83d\\ude00\"",
        "[]", "{}", "[[],[[]],{}]", "[1,2,3,4,5,6,7,8,9,10,11,12]", "{\"a\":{\"b\":{\"c\":[1,{\"d\":null}]}}}",
        "{\"event\":\"login\",\"user\":{\"id\":123,\"tags\":[\"a\",\"b\"],\"ok\":true},\"score\":0.5,\"big\":1e18}",
        "{\"z\":1,\"a\":2,\"m\":[true,false,null]}", "\"a\\u0000b\"",
    };
    for (size_t i = 0; i < sizeof corpus / sizeof *corpus; i++) roundtrip(corpus[i]);
    /* argument validation */
    bson_t d; bson_init(&d); size_t sk = 0;
    CHECK(json_to_bson_append(&d, "v", NULL, &sk) < 0);
    bson_free(&d);
    if (fails) { fprintf(stderr, "jsonbson_test: %d failure(s)\n", fails); return 1; }
    puts("jsonbson_test: ok");
    return 0;
}
