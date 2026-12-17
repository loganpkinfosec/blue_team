/* bson_test.c — build: gcc -fsanitize=address,undefined -Iserver/include tests/bson_test.c server/src/bson.c */
#include "bson.h"
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void build_sample(bson_t *d) {
    uint8_t oid[12]; CHECK(bson_oid_generate(oid) == 0);
    bson_init(d);
    bson_append_oid(d, "_id", oid);
    bson_append_utf8(d, "s", "h\xc3\xa9llo \"q\"\n", 11);
    bson_append_int32(d, "i32", -5);
    bson_append_int64(d, "i64", 1LL << 40);
    bson_append_double(d, "d", 2.5);
    bson_append_bool(d, "t", 1);
    bson_append_null(d, "n");
    bson_append_datetime(d, "when", 1700000000123LL);
    bson_append_binary(d, "bin", 0, "\x01\x02\x03", 3);
    bson_append_doc_begin(d, "sub");
      bson_append_int32(d, "x", 7);
      bson_append_array_begin(d, "arr");
        bson_append_utf8(d, "0", "a", 1); bson_append_int32(d, "1", 2);
      bson_append_array_end(d);
    bson_append_doc_end(d);
}

static void test_roundtrip(void) {
    bson_t d; build_sample(&d);
    CHECK(bson_finish(&d) == 0);
    CHECK(bson_finish(&d) == 0);
    CHECK(bson_validate(bson_data(&d), bson_len(&d)) == 0);
    bson_iter it; int32_t i32; int64_t i64, dt; double dv; int b; str_t s;
    CHECK(bson_find(bson_data(&d), bson_len(&d), "i32", &it) == 1 && bson_iter_int32(&it, &i32) == 0 && i32 == -5);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "i64", &it) == 1 && bson_iter_int64(&it, &i64) == 0 && i64 == (1LL << 40));
    CHECK(bson_find(bson_data(&d), bson_len(&d), "d", &it) == 1 && bson_iter_double(&it, &dv) == 0 && dv == 2.5);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "t", &it) == 1 && bson_iter_bool(&it, &b) == 0 && b == 1);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "when", &it) == 1 && bson_iter_datetime(&it, &dt) == 0 && dt == 1700000000123LL);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "s", &it) == 1 && bson_iter_utf8(&it, &s) == 0 && s.n == 11);
    CHECK(bson_iter_int32(&it, &i32) == -EINVAL);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "sub.x", &it) == 1 && bson_iter_as_int64(&it, &i64) == 0 && i64 == 7);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "sub.arr.1", &it) == 1 && bson_iter_int32(&it, &i32) == 0 && i32 == 2);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "sub.nope", &it) == 0);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "s.x", &it) == 0);
    CHECK(bson_find(bson_data(&d), bson_len(&d), "i3", &it) == 0);   /* prefix must not match */
    CHECK(bson_find(bson_data(&d), bson_len(&d), "", &it) == -EINVAL);

    buf_t j = {0};
    CHECK(bson_to_json(&j, bson_data(&d), bson_len(&d)) == 0);
    CHECK(buf_append_byte(&j, 0) == 0);
    CHECK(strstr((char *)j.p, "\"$oid\":\"") != NULL);
    CHECK(strstr((char *)j.p, "\"when\":{\"$date\":1700000000123}") != NULL);
    CHECK(strstr((char *)j.p, "\"s\":\"h\xc3\xa9llo \\\"q\\\"\\n\"") != NULL);
    CHECK(strstr((char *)j.p, "\"arr\":[\"a\",2]") != NULL);
    CHECK(strstr((char *)j.p, "\"$binary\":{\"base64\":\"AQID\",\"subType\":\"00\"}") != NULL);
    CHECK(strstr((char *)j.p, "\"n\":null") != NULL);
    buf_free(&j);
    bson_free(&d);
}

static void test_oid(void) {
    uint8_t a[12], b[12], c[12]; char hex[25];
    CHECK(bson_oid_generate(a) == 0 && bson_oid_generate(b) == 0);
    CHECK(memcmp(a, b, 12) != 0 && memcmp(a + 4, b + 4, 5) == 0);
    bson_oid_to_hex(a, hex);
    CHECK(strlen(hex) == 24 && bson_oid_from_hex(hex, 24, c) == 0 && memcmp(a, c, 12) == 0);
    CHECK(bson_oid_from_hex("zz", 2, c) == -EINVAL);
    CHECK(bson_oid_from_hex("gggggggggggggggggggggggg", 24, c) == -EINVAL);
}

static void test_builder_errors(void) {
    bson_t d; bson_init(&d);
    bson_append_doc_end(&d);                    /* underflow */
    CHECK(bson_finish(&d) == -EINVAL);
    bson_free(&d);
    bson_init(&d); bson_append_doc_begin(&d, "a");
    CHECK(bson_finish(&d) == -EINVAL);          /* unclosed */
    bson_free(&d);
    bson_init(&d);
    for (int i = 0; i < 40; i++) bson_append_doc_begin(&d, "n");
    CHECK(bson_finish(&d) == -E2BIG);           /* builder nesting limit */
    bson_free(&d);
    bson_init(&d); bson_finish(&d); bson_append_int32(&d, "late", 1);
    CHECK(bson_finish(&d) == -EINVAL);          /* append after finish */
    bson_free(&d);
}

/* Every truncation and many single-byte corruptions must be handled without crashing;
 * truncations must always be rejected. */
static void test_malformed(void) {
    bson_t d; build_sample(&d); CHECK(bson_finish(&d) == 0);
    size_t n = bson_len(&d);
    uint8_t *cp = malloc(n + 8);
    CHECK(cp != NULL); if (!cp) return;
    for (size_t l = 0; l < n; l++) {          /* exact-size heap copies so ASan sees overreads */
        uint8_t *t = malloc(l ? l : 1); CHECK(t != NULL); if (!t) break;
        memcpy(t, bson_data(&d), l);
        CHECK(bson_validate(t, l) != 0);
        bson_iter it; if (bson_iter_init(&it, t, l) == 0) while (bson_iter_next(&it) > 0) {}
        buf_t j = {0}; CHECK(bson_to_json(&j, t, l) != 0); buf_free(&j);
        free(t);
    }
    uint32_t seed = 12345;
    for (int iter = 0; iter < 200000; iter++) {
        uint8_t *t = malloc(n); CHECK(t != NULL); if (!t) break;
        memcpy(t, bson_data(&d), n);
        seed = seed * 1664525u + 1013904223u; int flips = 1 + (int)(seed >> 30);
        for (int f = 0; f < flips; f++) {
            seed = seed * 1664525u + 1013904223u; size_t pos = (seed >> 8) % n;
            seed = seed * 1664525u + 1013904223u; t[pos] = (uint8_t)(seed >> 16);
        }
        if (bson_validate(t, n) == 0) {      /* if accepted, everything must be walkable */
            buf_t j = {0}; CHECK(bson_to_json(&j, t, n) == 0); buf_free(&j);
            bson_iter it; bson_find(t, n, "sub.arr.1", &it);
        } else { buf_t j = {0}; bson_to_json(&j, t, n); buf_free(&j); }
        free(t);
    }
    free(cp);
    bson_free(&d);
}

static void test_handcrafted_bad(void) {
    /* oversized string length */
    uint8_t s1[] = {0x0f,0,0,0, 0x02,'a',0, 0xff,0xff,0xff,0x7f, 'x',0, 0};
    CHECK(bson_validate(s1, sizeof s1) != 0);
    /* string missing NUL terminator */
    uint8_t s2[] = {0x0e,0,0,0, 0x02,'a',0, 2,0,0,0, 'x','y', 0};
    CHECK(bson_validate(s2, sizeof s2) != 0);
    /* key without NUL */
    uint8_t s3[] = {0x08,0,0,0, 0x0a,'a','b','c', 0};
    CHECK(bson_validate(s3, sizeof s3) != 0);
    /* unknown type */
    uint8_t s4[] = {0x08,0,0,0, 0x7a,'a',0, 0};
    CHECK(bson_validate(s4, sizeof s4) != 0);
    /* header length != buffer length */
    uint8_t s5[] = {0x06,0,0,0, 0x0a,'a',0, 0};
    CHECK(bson_validate(s5, sizeof s5) != 0);
    /* negative binary length */
    uint8_t s6[] = {0x0f,0,0,0, 0x05,'a',0, 0xff,0xff,0xff,0xff, 0, 0, 0, 0};
    CHECK(bson_validate(s6, sizeof s6) != 0);
    /* bool value 2 */
    uint8_t s7[] = {0x09,0,0,0, 0x08,'a',0, 2, 0};
    CHECK(bson_validate(s7, sizeof s7) != 0);
    CHECK(bson_validate(NULL, 0) != 0);
    uint8_t ok[] = {5,0,0,0,0};
    CHECK(bson_validate(ok, 5) == 0);
}

/* nesting depth: 70 levels hand-built must be rejected; 60 accepted */
static size_t nested(uint8_t *out, int levels) {
    /* innermost: empty doc; wrap each level as {"a": <inner>} */
    size_t len = 5; memcpy(out, (uint8_t[]){5,0,0,0,0}, 5);
    for (int i = 0; i < levels; i++) {
        size_t nl = 4 + 1 + 2 + len + 1;
        memmove(out + 7 + 4, out, len);
        out[0] = (uint8_t)nl; out[1] = (uint8_t)(nl >> 8); out[2] = (uint8_t)(nl >> 16); out[3] = 0;
        out[4] = 0x03; out[5] = 'a'; out[6] = 0;
        /* inner doc now begins at 7; we moved it to 11 — fix by moving back */
        memmove(out + 7, out + 11, len);
        out[7 + len] = 0;
        len = nl;
    }
    return len;
}
static void test_depth(void) {
    static uint8_t buf[4096];
    size_t n = nested(buf, 60); CHECK(bson_validate(buf, n) == 0);
    n = nested(buf, 70); CHECK(bson_validate(buf, n) == -EBADMSG);
    buf_t j = {0}; CHECK(bson_to_json(&j, buf, n) != 0); buf_free(&j);
}

int main(void) {
    test_roundtrip(); test_oid(); test_builder_errors(); test_malformed(); test_handcrafted_bad(); test_depth();
    if (fails) { fprintf(stderr, "bson_test: %d FAILED\n", fails); return 1; }
    puts("bson_test: all passed");
    return 0;
}
