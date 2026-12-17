/* json_test.c — build: gcc -std=gnu11 -Wall -Wextra -g -fsanitize=address,undefined \
 *   -Iserver/include tests/json_test.c server/src/json.c -lm -o /tmp/json_test */
#include <stdio.h>
#include "json.h"

static int fails, runs;
#define CHECK(c) do { runs++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int parse(const char *s, json_doc **d) { return json_parse(s, strlen(s), d); }
static void ok(const char *s) {
    json_doc *d; int rc = parse(s, &d);
    if (rc) { fails++; printf("FAIL expected valid: %s (rc=%d)\n", s, rc); }
    else json_free(d);
    runs++;
}
static void bad(const char *s, int want) {
    json_doc *d = (json_doc *)1; int rc = parse(s, &d);
    runs++;
    if (rc >= 0 || (want && rc != want)) { fails++; printf("FAIL expected rc=%d got %d: %.60s\n", want, rc, s); if (rc == 0) json_free(d); }
    else if (d) { fails++; printf("FAIL out not NULL on error: %.60s\n", s); }
}

int main(void) {
    /* valid corpus */
    const char *good[] = { "null", "true", "false", "0", "-0", "1", "-1", "1.5", "1e5", "1E+5", "1e-5",
        "-1.25e10", "0.0", "123456789012345678901234567890", "\"\"", "\"abc\"", "[]", "{}", " [ ] ",
        "[1,2,3]", "{\"a\":1}", "{\"a\":{\"b\":[1,{\"c\":null}]}}", "\"\\u00e9\\ud83d\\ude00\"",
        "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", "\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"", "\t\r\n 1 \t\r\n",
        "\"\\u0000\"", "1e308", "5e-324", "{\"\":1}", "[[],[[]],{}]", "\"\xed\x9f\xbf\"", "\"\xf4\x8f\xbf\xbf\"" };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(good); i++) ok(good[i]);

    /* invalid corpus */
    const char *badv[] = { "", " ", "nul", "tru", "True", "NULL", "01", "-01", "00", "1.", ".5", "-", "+1",
        "1e", "1e+", "0x10", "NaN", "Infinity", "-Infinity", "[1,]", "[,1]", "[1 2]", "{\"a\":1,}", "{,}",
        "{\"a\" 1}", "{a:1}", "{'a':1}", "'a'", "\"abc", "\"a\nb\"", "\"a\tb\"", "\"\x01\"", "\"\\x\"",
        "\"\\u12\"", "\"\\u12G4\"", "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\"\\ud800x\"",
        "\"\\udc00\\ud800\"", "[1]x", "[1] [2]", "{} {}", "1 2", "// c\n1", "[", "{", "{\"a\"", "{\"a\":",
        "[1", "\"\\", "\"\\u", "\xef\xbb\xbf" "1" /* BOM */ , "\"\xc0\x80\"", "\"\xc1\xbf\"", "\"\xe0\x80\x80\"",
        "\"\xed\xa0\x80\"" /* surrogate */, "\"\xf4\x90\x80\x80\"", "\"\xf8\x88\x80\x80\x80\"", "\"\x80\"",
        "\"\xff\"", "\"\xc3\"", "\"\xe2\x82\"", "\"\xf0\x9f\x98\"", "{\"a\":1,\"a\":2}", "{\"a\":1,\"b\":2,\"a\":3}",
        "{\"a\":1,\"\\u0061\":2}", "-.5", "1.e3", "1e5.5", "--1", "[1,,2]", "\"abc\"x", "tru e" };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(badv); i++) bad(badv[i], 0);

    /* huge numbers */
    bad("1e999", -ERANGE); bad("-1e999", -ERANGE);
    { json_doc *d; CHECK(parse("1e-999", &d) == 0); double v; CHECK(json_get_num(json_root(d), &v) == 0 && v == 0.0); json_free(d); }
    { char *big = malloc(5000); memset(big, '9', 4999); big[4999] = 0;
      bad(big, -ERANGE); free(big); }                                  /* too long to convert */
    { char big[400]; memset(big, '1', 308); big[308] = 0;              /* 1.1e307 ≈ ok */
      json_doc *d; CHECK(parse(big, &d) == 0); json_free(d); }
    { char big[400]; memset(big, '1', 320); big[320] = 0; bad(big, -ERANGE); }

    /* numeric values */
    { json_doc *d; double v = 0; CHECK(parse("[1,-2,0.5,1e2,-0,123456789012345]", &d) == 0);
      const json_val *a = json_root(d); CHECK(json_arr_len(a) == 6);
      json_get_num(json_arr_at(a, 0), &v); CHECK(v == 1); json_get_num(json_arr_at(a, 1), &v); CHECK(v == -2);
      json_get_num(json_arr_at(a, 2), &v); CHECK(v == 0.5); json_get_num(json_arr_at(a, 3), &v); CHECK(v == 100);
      json_get_num(json_arr_at(a, 5), &v); CHECK(v == 123456789012345.0);
      CHECK(json_arr_at(a, 6) == NULL); json_free(d); }

    /* depth: 64 ok, 65 → -E2BIG */
    { char s[300]; int n = 64; memset(s, '[', n); memset(s + n, ']', n); s[2 * n] = 0; ok(s);
      n = 65; memset(s, '[', n); memset(s + n, ']', n); s[2 * n] = 0; bad(s, -E2BIG);
      n = 64; memset(s, '[', n - 1); s[n - 1] = '{'; s[n] = '}'; memset(s + n + 1, ']', n - 1); s[2 * n] = 0; ok(s); }
    { size_t n = 200000; char *s = malloc(n + 1); memset(s, '[', n); s[n] = 0;   /* unclosed + deep: no stack blow-up */
      bad(s, -E2BIG); free(s); }
    { size_t n = 100000; char *s = malloc(2 * n + 1); for (size_t i = 0; i < n; i++) { s[2 * i] = '{'; s[2 * i + 1] = '"'; }
      s[2 * n] = 0; bad(s, 0); free(s); }

    /* accessors & decoding */
    { const char *src = "{\"name\":\"h\\u00e9llo\\ud83d\\ude00\",\"on\":true,\"off\":false,\"n\":null,\"num\":42,"
                        "\"arr\":[\"x\",{\"k\":1}],\"nul\":\"a\\u0000b\"}";
      json_doc *d; CHECK(parse(src, &d) == 0); const json_val *r = json_root(d);
      CHECK(json_typeof(r) == JSON_OBJ); str_t s = {0}; int b = 0;
      CHECK(json_get_str(json_obj_get(r, "name"), &s) == 0);
      CHECK(s.n == 10 && memcmp(s.p, "h\xc3\xa9llo\xf0\x9f\x98\x80", 10) == 0 && s.p[s.n] == 0);
      CHECK(json_get_bool(json_obj_get(r, "on"), &b) == 0 && b == 1);
      CHECK(json_get_bool(json_obj_get(r, "off"), &b) == 0 && b == 0);
      CHECK(json_typeof(json_obj_get(r, "n")) == JSON_NULL);
      CHECK(json_obj_get(r, "missing") == NULL);
      CHECK(json_get_str(json_obj_get(r, "num"), &s) == -EINVAL);   /* type mismatch */
      CHECK(json_get_bool(NULL, &b) == -EINVAL);
      CHECK(json_get_str(json_obj_get(r, "nul"), &s) == 0 && s.n == 3 && s.p[1] == 0);
      const json_val *a = json_obj_get(r, "arr"); CHECK(json_arr_len(a) == 2);
      CHECK(json_get_str(json_arr_at(a, 0), &s) == 0 && s.n == 1 && s.p[0] == 'x');
      CHECK(json_obj_get(json_arr_at(a, 1), "k") != NULL);
      CHECK(json_obj_get(a, "k") == NULL && json_arr_len(r) == 0);
      json_free(d); }

    /* no NUL reliance: parse a non-terminated slice */
    { char raw[3] = { '[', '1', ']' }; char *heap = malloc(3); memcpy(heap, raw, 3);
      json_doc *d; CHECK(json_parse(heap, 3, &d) == 0); json_free(d);
      CHECK(json_parse(heap, 2, &d) < 0); free(heap); }

    /* large object: dup detection via hash path, many keys */
    { size_t nk = 20000; buf_t b = {0}; buf_append_str(&b, "{");
      char t[48];
      for (size_t i = 0; i < nk; i++) { int l = snprintf(t, sizeof t, "%s\"k%zu\":%zu", i ? "," : "", i, i); buf_append(&b, t, (size_t)l); }
      buf_append_str(&b, "}");
      json_doc *d; CHECK(json_parse((char *)b.p, b.len, &d) == 0); CHECK(json_obj_len(json_root(d)) == nk);
      double v; CHECK(json_get_num(json_obj_get(json_root(d), "k19999"), &v) == 0 && v == 19999); json_free(d);
      b.len--; buf_append_str(&b, ",\"k777\":1}");
      CHECK(json_parse((char *)b.p, b.len, &d) == -EINVAL);
      buf_free(&b); }

    /* big array parses (multiple arena chunks) */
    { size_t n = 300000; buf_t b = {0}; buf_append_str(&b, "[");
      for (size_t i = 0; i < n; i++) buf_append_str(&b, i ? ",\"abcdefgh\"" : "\"abcdefgh\"");
      buf_append_str(&b, "]"); json_doc *d;
      CHECK(json_parse((char *)b.p, b.len, &d) == 0 && json_arr_len(json_root(d)) == n); json_free(d); buf_free(&b); }

    /* writer */
    { buf_t b = {0};
      CHECK(json_write_str(&b, "a\"b\\c\n\t\x01\x1f/", 10) == 0);
      CHECK(b.len == strlen("\"a\\\"b\\\\c\\n\\t\\u0001\\u001f/\"") && memcmp(b.p, "\"a\\\"b\\\\c\\n\\t\\u0001\\u001f/\"", b.len) == 0);
      buf_reset(&b); CHECK(json_write_str(&b, "\xc3\xa9\xff\xc0\x80z\xed\xa0\x80", 9) == 0);
      /* é kept; \xff, \xc0, \x80, \xed\xa0\x80 (3 bytes) → one U+FFFD per bad byte */
      json_doc *d; CHECK(json_parse((char *)b.p, b.len, &d) == 0);   /* output always parses */
      str_t s; CHECK(json_get_str(json_root(d), &s) == 0 && memcmp(s.p, "\xc3\xa9", 2) == 0); json_free(d);
      buf_reset(&b); CHECK(json_write_str(&b, "", 0) == 0 && b.len == 2);
      buf_reset(&b); CHECK(json_write_str(&b, "a\0b", 3) == 0 && memcmp(b.p, "\"a\\u0000b\"", 9) == 0);
      /* roundtrip of every single byte value */
      for (int c = 0; c < 256; c++) { char ch = (char)c; buf_reset(&b); CHECK(json_write_str(&b, &ch, 1) == 0 && json_parse((char *)b.p, b.len, &d) == 0); json_free(d); }
      buf_free(&b); }

    /* deterministic fuzz: mutate valid docs, must never crash (ASan/UBSan) */
    { const char *seed = "{\"a\":[1,2.5e3,\"x\\u00e9\\ud83d\\ude00\",{\"b\":null,\"c\":true}],\"d\":\"\xc3\xa9\"}";
      size_t sl = strlen(seed); char *m = malloc(sl); uint32_t st = 12345;
      for (int it = 0; it < 200000; it++) {
          memcpy(m, seed, sl);
          st = st * 1664525u + 1013904223u; int k = 1 + (int)((st >> 24) & 3);
          for (int j = 0; j < k; j++) { st = st * 1664525u + 1013904223u; m[(st >> 8) % sl] = (char)(st >> 3); }
          size_t len = sl; st = st * 1664525u + 1013904223u; if ((st >> 28) == 0) len = (st >> 4) % (sl + 1);
          char *h = malloc(len ? len : 1); memcpy(h, m, len);
          json_doc *d; if (json_parse(h, len, &d) == 0) json_free(d);
          free(h);
      }
      free(m); runs++; }

    printf("%d checks, %d failures\n", runs, fails);
    return fails ? 1 : 0;
}
