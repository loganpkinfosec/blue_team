/* build: gcc -std=gnu11 -Wall -Wextra -g -fsanitize=address,undefined -Iserver/include \
 *   tests/token_test.c server/src/token.c -o /tmp/token_test */
#include <stdio.h>
#include "token.h"

static int fails, runs;
#define CHECK(c) do { runs++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int cmp(const void *a, const void *b) { return memcmp(a, b, TOKEN_STR_LEN); }

int main(void) {
    char t[TOKEN_STR_LEN + 1];
    CHECK(token_generate(t, sizeof t) == 0);
    CHECK(strlen(t) == TOKEN_STR_LEN);
    CHECK(token_validate((str_t){ t, strlen(t) }) == 1);
    CHECK(token_generate(t, TOKEN_STR_LEN) == -EINVAL);       /* no room for NUL */
    CHECK(token_generate(NULL, 100) == -EINVAL);

    enum { N = 10000 };
    char (*all)[TOKEN_STR_LEN] = malloc((size_t)N * TOKEN_STR_LEN);
    CHECK(all != NULL);
    int seen[64] = {0}, alpha_ok = 1;
    for (int i = 0; i < N; i++) {
        CHECK(token_generate(t, sizeof t) == 0);
        if (strlen(t) != TOKEN_STR_LEN || !token_validate((str_t){ t, TOKEN_STR_LEN })) alpha_ok = 0;
        memcpy(all[i], t, TOKEN_STR_LEN);
        for (int j = 0; j < TOKEN_STR_LEN; j++) {
            const char *p = strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", t[j]);
            if (!p) alpha_ok = 0; else seen[p - "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"]++;
        }
    }
    CHECK(alpha_ok);
    qsort(all, N, TOKEN_STR_LEN, cmp);
    int dups = 0; for (int i = 1; i < N; i++) if (memcmp(all[i], all[i - 1], TOKEN_STR_LEN) == 0) dups++;
    CHECK(dups == 0);
    int missing = 0; for (int i = 0; i < 64; i++) if (!seen[i]) missing++;   /* sanity: all 64 symbols appear */
    CHECK(missing == 0);
    free(all);

    /* validate: wrong length / alphabet */
    char v[TOKEN_STR_LEN + 2]; memset(v, 'A', sizeof v);
    CHECK(token_validate((str_t){ v, TOKEN_STR_LEN }) == 1);
    CHECK(token_validate((str_t){ v, TOKEN_STR_LEN - 1 }) == 0);
    CHECK(token_validate((str_t){ v, TOKEN_STR_LEN + 1 }) == 0);
    CHECK(token_validate((str_t){ v, 0 }) == 0);
    CHECK(token_validate((str_t){ NULL, TOKEN_STR_LEN }) == 0);
    const char bad[] = { '+', '/', '=', ' ', '.', '\0', '\n', '%', '~', (char)0x80, (char)0xff, '@', '[', '`', '{', ':', '/' };
    for (size_t i = 0; i < sizeof bad; i++) for (int pos = 0; pos < TOKEN_STR_LEN; pos += 14) {
        memset(v, 'a', sizeof v); v[pos] = bad[i];
        CHECK(token_validate((str_t){ v, TOKEN_STR_LEN }) == 0);
    }
    memset(v, '-', TOKEN_STR_LEN); CHECK(token_validate((str_t){ v, TOKEN_STR_LEN }) == 1);
    memset(v, '_', TOKEN_STR_LEN); CHECK(token_validate((str_t){ v, TOKEN_STR_LEN }) == 1);


    /* D71 token_validate_custom. Base: 42 distinct chars, canonical last char. */
    {
        static const char B[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopA";
        _Static_assert(sizeof B - 1 == TOKEN_STR_LEN, "base token length");
        const char *why = NULL;
#define WHY(s, n, w) (why = NULL, token_validate_custom((str_t){ (s), (n) }, &why) == 0 && why && !strcmp(why, (w)))
        int bad_gen = 0;
        for (int i = 0; i < 100000; i++)
            if (token_generate(t, sizeof t) != 0 || token_validate_custom((str_t){ t, TOKEN_STR_LEN }, &why) != 1) bad_gen++;
        CHECK(bad_gen == 0);
        CHECK(why == NULL);                                    /* untouched on success */
        CHECK(token_validate_custom((str_t){ B, TOKEN_STR_LEN }, NULL) == 1);
        char x[TOKEN_STR_LEN + 2];
        memset(x, 'A', sizeof x); memcpy(x, B, TOKEN_STR_LEN);
        CHECK(WHY(x, TOKEN_STR_LEN - 1, "format"));
        CHECK(WHY(x, TOKEN_STR_LEN + 1, "format"));
        CHECK(WHY(x, 0, "format"));
        CHECK(WHY(NULL, TOKEN_STR_LEN, "format"));
        CHECK(WHY(x, (size_t)-1, "format"));
        CHECK(token_validate_custom((str_t){ x, 0 }, NULL) == 0);   /* NULL why on failure */
        for (size_t i = 0; i < sizeof bad; i++) {
            memcpy(x, B, TOKEN_STR_LEN); x[i % TOKEN_STR_LEN] = bad[i];
            CHECK(WHY(x, TOKEN_STR_LEN, "format"));
        }
        /* last char: exactly the 16 values whose low 2 bits are clear decode to 32 bytes */
        static const char AB[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int wrong = 0;
        for (int i = 0; i < 64; i++) {
            memcpy(x, B, TOKEN_STR_LEN); x[TOKEN_STR_LEN - 1] = AB[i];
            int ok = i % 4 == 0;
            if (ok ? !token_validate_custom((str_t){ x, TOKEN_STR_LEN }, &why) : !WHY(x, TOKEN_STR_LEN, "encoding")) wrong++;
        }
        CHECK(wrong == 0);
        /* distinct chars: 15 is weak, 16 passes; weak only after the encoding check */
        for (int d = 1; d <= 20; d++) {
            for (int i = 0; i < TOKEN_STR_LEN; i++) x[i] = AB[i % d];
            x[TOKEN_STR_LEN - 1] = 'A';
            if (d < TOKEN_MIN_DISTINCT) CHECK(WHY(x, TOKEN_STR_LEN, "weak"));
            else CHECK(token_validate_custom((str_t){ x, TOKEN_STR_LEN }, &why) == 1);
        }
        for (int i = 0; i < TOKEN_STR_LEN; i++) x[i] = "09-_azAZ"[i % 8];   /* both halves of the ASCII bitmap */
        x[TOKEN_STR_LEN - 1] = 'A';
        CHECK(WHY(x, TOKEN_STR_LEN, "weak"));
        memset(x, 'B', TOKEN_STR_LEN);
        CHECK(WHY(x, TOKEN_STR_LEN, "encoding"));

        /* token_from_uri */
        static const struct { const char *in; const char *tok; } U[] = {
            { "abc", "abc" }, { "https://h/hook/abc", "abc" }, { "wss://h:8080/hook/abc", "abc" },
            { "https://[::1]:8080/hook/abc", "abc" }, { "https://h/hook/a", "a" },
            { "", NULL }, { "/", NULL }, { "a/b", NULL }, { "a?b", NULL }, { "a#b", NULL }, { "/hook/abc", NULL },
            { "http://h/hook/abc", NULL }, { "ws://h/hook/abc", NULL }, { "HTTPS://h/hook/abc", NULL },
            { "https://", NULL }, { "https:///hook/abc", NULL }, { "https://h", NULL }, { "https://h/", NULL },
            { "https://h/hook", NULL }, { "https://h/hook/", NULL }, { "https://h/hook/abc/", NULL },
            { "https://h/hook/abc?x=1", NULL }, { "https://h/hook/abc#f", NULL }, { "https://h/hook//abc", NULL },
            { "https://h/x/hook/abc", NULL }, { "https://h//hook/abc", NULL }, { "https://h/Hook/abc", NULL },
            { "https://h?/hook/abc", NULL }, { "https://h#/hook/abc", NULL }, { "https://h h/hook/abc", NULL },
            { "https://h\n/hook/abc", NULL }, { "https://h\xc3\xa9/hook/abc", NULL }, { "wss://", NULL }, { "wss:///hook/abc", NULL },
        };
        for (size_t i = 0; i < sizeof U / sizeof U[0]; i++) {
            size_t ul = strlen(U[i].in);
            char *h = malloc(ul ? ul : 1);                     /* exact-size copy, no NUL: ASan sees an over-read */
            CHECK(h != NULL);
            if (!h) break;
            memcpy(h, U[i].in, ul);
            str_t got = { "x", 1 };
            int r = token_from_uri((str_t){ h, ul }, &got);
            int good = U[i].tok ? r == 1 && got.n == strlen(U[i].tok) && !memcmp(got.p, U[i].tok, got.n)
                                : r == 0 && got.p == NULL && got.n == 0;
            if (!good) printf("uri case %zu\n", i);
            CHECK(good);
            free(h);
        }
        str_t got;
        CHECK(token_from_uri((str_t){ NULL, 5 }, &got) == 0);
        CHECK(token_from_uri((str_t){ "abc", 3 }, NULL) == 0);
    }
    /* base64url known vectors (RFC 4648 §10, url alphabet, no padding) */
    char o[16]; size_t n;
    n = b64url_encode((const uint8_t *)"foobar", 6, o); CHECK(n == 8 && memcmp(o, "Zm9vYmFy", 8) == 0);
    n = b64url_encode((const uint8_t *)"fooba", 5, o); CHECK(n == 7 && memcmp(o, "Zm9vYmE", 7) == 0);
    n = b64url_encode((const uint8_t *)"f", 1, o); CHECK(n == 2 && memcmp(o, "Zg", 2) == 0);
    n = b64url_encode((const uint8_t *)"\xfb\xff\xbf", 3, o); CHECK(n == 4 && memcmp(o, "-_-_", 4) == 0);

    printf("%d checks, %d failures\n", runs, fails);
    return fails ? 1 : 0;
}
