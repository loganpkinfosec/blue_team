/* query_test.c — sq_parse/sq_eval against the real ac.c. */
#include "../server/include/query.h"
#include <stdio.h>
#include <assert.h>


static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static sq_query *P(const char *s) { char e[96]; sq_query *q = NULL; int rc = sq_parse(s, strlen(s), &q, e, sizeof e); if (rc) printf("parse '%s': %s\n", s, e); CHECK(rc == 0); return q; }
static void BAD(const char *s, const char *why) {
    char e[96] = ""; sq_query *q = (sq_query *)1; int rc = sq_parse(s, strlen(s), &q, e, sizeof e);
    CHECK(rc == -EINVAL); CHECK(q == (sq_query *)1); if (why) CHECK(strstr(e, why) != NULL);
    if (rc != -EINVAL || (why && !strstr(e, why))) printf("  '%s' -> %d '%s'\n", s, rc, e);
}

int main(void) {
    sq_query *q = P("cmd.exe AND powershell");
    CHECK(sq_nterms(q) == 2); CHECK(!sq_eval(q, 0)); CHECK(!sq_eval(q, 1)); CHECK(!sq_eval(q, 2)); CHECK(sq_eval(q, 3)); sq_free(q);

    q = P("foo OR cmd.exe");                   /* either term */
    CHECK(!sq_eval(q, 0)); CHECK(sq_eval(q, 1)); CHECK(sq_eval(q, 2)); sq_free(q);

    q = P("a b OR c");                         /* adjacency = AND, AND binds tighter: (a&b)|c */
    CHECK(sq_nterms(q) == 3); CHECK(sq_eval(q, 3)); CHECK(sq_eval(q, 4)); CHECK(!sq_eval(q, 1)); CHECK(!sq_eval(q, 2)); CHECK(!sq_eval(q, 0)); sq_free(q);

    q = P("a and b Or c oR d");                /* keywords case-insensitive */
    CHECK(sq_nterms(q) == 4); CHECK(sq_eval(q, 3)); CHECK(sq_eval(q, 4)); CHECK(sq_eval(q, 8)); CHECK(!sq_eval(q, 1)); CHECK(!sq_eval(q, 2)); sq_free(q);

    q = P("\"x AND y\" \"or\"");               /* quoted keywords are terms, spaces kept */
    CHECK(sq_nterms(q) == 2); CHECK(sq_terms(q)[0].len == 7); CHECK(memcmp(sq_terms(q)[0].bytes, "x AND y", 7) == 0);
    CHECK(sq_terms(q)[1].len == 2); sq_free(q);

    q = P("\"say \\\"hi\\\"\"");                /* "say \"hi\"" -> say "hi" */
    CHECK(sq_nterms(q) == 1); CHECK(sq_terms(q)[0].len == 8); CHECK(memcmp(sq_terms(q)[0].bytes, "say \"hi\"", 8) == 0); sq_free(q);

    q = P("\"a\\\\\" b");                       /* "a\\" ends the quote after the escaped backslash: term a\ then b */
    CHECK(sq_nterms(q) == 2); CHECK(sq_terms(q)[0].len == 2); sq_free(q);

    q = P("{ 41 41 ?? 11 42 } OR a?c");        /* hex with spaces is one term; ? wildcard */
    CHECK(sq_nterms(q) == 2); CHECK(sq_terms(q)[0].len == 5); CHECK(sq_terms(q)[0].mask[2] == 0); CHECK(sq_terms(q)[1].mask[1] == 0); sq_free(q);

    q = P("  one  "); CHECK(sq_nterms(q) == 1); CHECK(sq_eval(q, 1)); sq_free(q);

    BAD("", "empty"); BAD("   ", "empty"); BAD("AND", "AND"); BAD("OR a", "OR"); BAD("a AND", "dangling");
    BAD("a OR", "dangling"); BAD("a AND OR b", "OR"); BAD("a OR AND b", "AND"); BAD("\"abc", "unterminated"); BAD("\"abc\\\"", "unterminated");
    BAD("{ zz }", NULL); BAD("\"\"", NULL);

    char big[64 * 4 + 8] = ""; for (int i = 0; i < 64; i++) strcat(big, "ab ");
    q = P(big); CHECK(sq_nterms(q) == 64); CHECK(sq_eval(q, ~(uint64_t)0)); CHECK(!sq_eval(q, ~(uint64_t)0 >> 1)); sq_free(q);
    strcat(big, "ab"); BAD(big, "too many");

    char *huge = malloc(9000); memset(huge, 'a', 8999); huge[8999] = 0; BAD(huge, "too long"); free(huge);
    CHECK(sq_parse(NULL, 0, &q, NULL, 0) == -EINVAL);
    sq_free(NULL);
    if (fails) { printf("%d FAILED\n", fails); return 1; }
    printf("query_test: all passed\n"); return 0;
}
