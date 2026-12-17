/* ac_test — presets from the walkthrough, edge cases, differential fuzz vs brute force, 8-thread scan. */
#include "ac.h"
#include <stdio.h>
#include <pthread.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef struct { uint8_t *hit; size_t *start; } hits_t;
static int on_hit(int r, size_t st, void *ud) { hits_t *h = ud; h->hit[r]++; h->start[r] = st; return 0; }

/* compile patterns, scan, return bitmask of rules hit (each must be hit at most once) */
static unsigned run(const char **pats, int n, const char *text, size_t tl, size_t *starts) {
    ac_rule R[16]; char err[64];
    for (int i = 0; i < n; i++) CHECK(ac_pattern_compile(pats[i], strlen(pats[i]), &R[i], err, sizeof err) == 0);
    ac_automaton *a; ac_scratch *s;
    CHECK(ac_build(R, n, &a) == 0 && ac_scratch_new(a, &s) == 0);
    uint8_t hit[16] = {0}; size_t st[16] = {0}; hits_t h = { hit, st };
    int rc = ac_scan(a, s, (const uint8_t *)text, tl, on_hit, &h);
    unsigned m = 0;
    for (int i = 0; i < n; i++) { CHECK(hit[i] <= 1); if (hit[i]) m |= 1u << i; if (starts) starts[i] = st[i]; }
    CHECK(rc == __builtin_popcount(m));
    ac_scratch_free(s); ac_free(a);
    for (int i = 0; i < n; i++) ac_rule_free(&R[i]);
    return m;
}

static void presets(void) {
    const char *p1[] = {"she", "hers", "e?x", "?she"}, *p2[] = {"he", "she", "his", "hers"};
    const char *p3[] = {"abc", "b"}, *p4[] = {"ha", "he", "hi", "ho", "hu", "oh"};
    size_t st[16];
    CHECK(run(p1, 4, "she hers e x she", 16, st) == 0xF && st[3] == 12 && st[2] == 9);
    CHECK(run(p2, 4, "she looked at this example", 26, NULL) == 7);
    CHECK(run(p3, 2, "abc", 3, NULL) == 3);
    CHECK(run(p4, 6, "uh oh hi", 8, NULL) == ((1u << 2) | (1u << 5)));
}

static void edges(void) {
    const char *lit[] = {"a\\?b"}, *wild[] = {"???", "??????"}, *hex[] = {"{ 41 ?? 42 }"}, *e[] = {"ab", "abc"};
    CHECK(run(lit, 1, "a?b", 3, NULL) == 1);      /* literal 0x3F matches */
    CHECK(run(lit, 1, "axb", 3, NULL) == 0);
    CHECK(run(wild, 2, "abcd", 4, NULL) == 1);    /* all-wildcard, length gate */
    CHECK(run(wild, 2, "abc", 3, NULL) == 1);
    CHECK(run(wild, 2, "ab", 2, NULL) == 0);
    CHECK(run(hex, 1, "AzB", 3, NULL) == 1 && run(hex, 1, "AzC", 3, NULL) == 0);
    CHECK(run(e, 2, "ab", 2, NULL) == 1);         /* start and end of payload */
    CHECK(run(e, 2, "abc", 3, NULL) == 3);
    CHECK(run(e, 2, "", 0, NULL) == 0);
    ac_automaton *a; CHECK(ac_build(NULL, 0, &a) == 0);
    ac_scratch *s; CHECK(ac_scratch_new(a, &s) == 0);
    CHECK(ac_scan(a, s, (const uint8_t *)"x", 1, NULL, NULL) == 0);
    ac_automaton *b; CHECK(ac_build(NULL, 0, &b) == 0);
    CHECK(ac_scan(b, s, (const uint8_t *)"x", 1, NULL, NULL) == -EINVAL);   /* foreign scratch */
    ac_scratch_free(s); ac_free(a); ac_free(b);
}

static void compile_errs(void) {
    ac_rule r; char err[64];
    const char *bad[] = {"", "{ 41 4 }", "{ 41 4G }", "{ 41", "{}", "{ ? }"};
    for (size_t i = 0; i < SIEM_ARRAY_LEN(bad); i++) {
        err[0] = 0; r.bytes = NULL;
        CHECK(ac_pattern_compile(bad[i], strlen(bad[i]), &r, err, sizeof err) == -EINVAL && err[0] && !r.bytes);
    }
    CHECK(ac_pattern_compile("x", 1, &r, NULL, 0) == 0); ac_rule_free(&r);
    CHECK(ac_pattern_compile("a\\\\?", 4, &r, err, sizeof err) == 0 && r.len == 3 && r.bytes[1] == '\\' && !r.mask[2]);
    ac_rule_free(&r);
    char big[AC_MAX_PATTERN + 2]; memset(big, 'a', sizeof big);
    CHECK(ac_pattern_compile(big, AC_MAX_PATTERN, &r, err, sizeof err) == 0); ac_rule_free(&r);
    CHECK(ac_pattern_compile(big, AC_MAX_PATTERN + 1, &r, err, sizeof err) == -EINVAL);
}

/* --- differential fuzz --- */
static uint64_t rng = 88172645463325252ull;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 16); }

static int brute(const ac_rule *r, const uint8_t *d, size_t n) {
    for (size_t s = 0; s + r->len <= n; s++) {
        size_t j = 0;
        while (j < r->len && (!r->mask[j] || d[s + j] == r->bytes[j])) j++;
        if (j == r->len) return 1;
    }
    return 0;
}

static void fuzz(int iters) {
    for (int it = 0; it < iters; it++) {
        int nr = 1 + rnd() % 12, alpha = 2 + rnd() % 3;
        ac_rule R[12];
        for (int i = 0; i < nr; i++) {
            size_t len = 1 + rnd() % 8;
            R[i].bytes = malloc(len); R[i].mask = malloc(len); R[i].len = (uint16_t)len;
            for (size_t j = 0; j < len; j++) {
                R[i].mask[j] = rnd() % 4 != 0;
                R[i].bytes[j] = (uint8_t)(rnd() % 8 == 0 ? '?' : 'a' + rnd() % alpha);
            }
        }
        uint8_t d[64]; size_t n = rnd() % 40;
        for (size_t j = 0; j < n; j++) d[j] = (uint8_t)(rnd() % 8 == 0 ? '?' : 'a' + rnd() % alpha);
        ac_automaton *a; ac_scratch *s; uint8_t hit[12] = {0}; size_t st[12]; hits_t h = { hit, st };
        CHECK(ac_build(R, nr, &a) == 0 && ac_scratch_new(a, &s) == 0);
        CHECK(ac_scan(a, s, d, n, on_hit, &h) >= 0);
        CHECK(ac_scan(a, s, d, n, on_hit, &h) >= 0);   /* second packet on same scratch: hits double */
        for (int i = 0; i < nr; i++) {
            int b = brute(&R[i], d, n);
            if (hit[i] != 2 * b) { CHECK(0); fprintf(stderr, " it=%d rule=%d got=%d want=%d\n", it, i, hit[i], b); break; }
        }
        ac_scratch_free(s); ac_free(a);
        for (int i = 0; i < nr; i++) ac_rule_free(&R[i]);
        if (fails) return;
    }
}

/* --- threads --- */
static ac_automaton *shared;
static void *worker(void *arg) {
    long id = (long)arg; ac_scratch *s;
    if (ac_scratch_new(shared, &s)) { fails++; return NULL; }
    for (int i = 0; i < 20000; i++) {
        char buf[32]; int n = snprintf(buf, sizeof buf, "xx%ldabc%dzz", id, i % 7);
        int c = ac_scan(shared, s, (const uint8_t *)buf, (size_t)n, NULL, NULL);
        if (c != 3) { fails++; break; }   /* abc, a?c, ???  */
    }
    ac_scratch_free(s);
    return NULL;
}

static void threads(void) {
    const char *p[] = {"abc", "a?c", "???", "nomatch"}; ac_rule R[4];
    for (int i = 0; i < 4; i++) CHECK(ac_pattern_compile(p[i], strlen(p[i]), &R[i], NULL, 0) == 0);
    CHECK(ac_build(R, 4, &shared) == 0);
    pthread_t t[8];
    for (long i = 0; i < 8; i++) pthread_create(&t[i], NULL, worker, (void *)i);
    for (int i = 0; i < 8; i++) pthread_join(t[i], NULL);
    ac_free(shared);
    for (int i = 0; i < 4; i++) ac_rule_free(&R[i]);
}

int main(void) {
    presets(); edges(); compile_errs(); fuzz(200000); threads();
    if (fails) { fprintf(stderr, "ac_test: %d FAILED\n", fails); return 1; }
    puts("ac_test: ok");
    return 0;
}
