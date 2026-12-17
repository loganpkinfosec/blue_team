/* ac_ids_equiv_test.c — D33: our ac engine vs the ids engine on the same pattern sets: same "any match" and same lowest
 * matching rule. Random sets over a tiny alphabet (forces overlaps, prefixes, suffixes) plus fixed edge cases. OWNER: crew-1.
 * tests/vendor/ids_ahocorasick.h: unmodified copy of /home/gaia/blue_team/ids/ids_ahocorasick.h (test-only). */
#include "ac.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The shim ids expects. '?' (0x3F) is its wildcard byte, so our patterns never use a literal 0x3F. */
typedef struct rule_entry { unsigned char *pointer; short len; } rule_entry;
#define QUESTION_MARK_HEX 0x3F
static inline int rule_matches_here(const unsigned char *d, const unsigned char *p, int len) {
    for (int i = 0; i < len; i++) if (p[i] != QUESTION_MARK_HEX && p[i] != d[i]) return 0;
    return 1;
}
static inline int rule_children_match(rule_entry *r, unsigned char *d, long long n) { (void)r; (void)d; (void)n; return 1; }
/* Both engines export ac_automaton/ac_build/ac_scan/ac_free: rename the vendor ones. */
#define ac_automaton ids_ac_automaton
#define ac_free ids_ac_free
#define ac_build ids_ac_build
#define ac_scan ids_ac_scan
#include "vendor/ids_ahocorasick.h"
#undef ac_automaton
#undef ac_free
#undef ac_build
#undef ac_scan

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAXP 64
#define MAXL 24
typedef struct { unsigned char p[MAXP][MAXL]; short len[MAXP]; int n; } set_t;   /* 0x3F = wildcard */

static int lowest(int i, size_t s, void *ud) { (void)s; int *m = ud; if (*m < 0 || i < *m) *m = i; return 0; }

/* One CHECK per set: both engines agree on every payload. */
static void compare(const set_t *s, unsigned char (*pay)[256], const int *plen, int npay, const char *what) {
    ac_rule r[MAXP];
    rule_entry e[MAXP];
    ac_automaton *a = NULL;
    ac_scratch *sc = NULL;
    ids_ac_automaton ia;
    memset(&ia, 0, sizeof ia);   /* ids_ac_build frees the struct first */
    for (int i = 0; i < s->n; i++) {
        r[i].len = (uint16_t)s->len[i];
        r[i].bytes = malloc(MAXL);
        r[i].mask = malloc(MAXL);
        if (!r[i].bytes || !r[i].mask) { CHECK(!"oom"); exit(1); }
        for (int k = 0; k < s->len[i]; k++) {
            int w = s->p[i][k] == QUESTION_MARK_HEX;
            r[i].bytes[k] = w ? 0 : s->p[i][k];
            r[i].mask[k] = w ? 0 : 0xFF;
        }
        e[i] = (rule_entry){ (unsigned char *)s->p[i], s->len[i] };
    }
    CHECK(ac_build(r, s->n, &a) == 0 && ac_scratch_new(a, &sc) == 0);
    CHECK(ids_ac_build(&ia, e, s->n) == 0);
    int bad = 0;
    for (int j = 0; a && sc && j < npay && !bad; j++) {
        int ours = -1, theirs = ids_ac_scan(&ia, pay[j], plen[j]);
        if (ac_scan(a, sc, pay[j], (size_t)plen[j], lowest, &ours) < 0) ours = -2;
        if (ours != theirs) {
            bad = 1;
            fprintf(stderr, "%s: payload %d (len %d): ours %d ids %d\n", what, j, plen[j], ours, theirs);
        }
    }
    CHECK(!bad);
    ids_ac_free(&ia);
    ac_scratch_free(sc);
    ac_free(a);
    for (int i = 0; i < s->n; i++) ac_rule_free(&r[i]);
}

static unsigned rnd(void) {   /* xorshift32: fixed seed, reproducible */
    static unsigned x = 2463534242u;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x;
}

static void add(set_t *s, const char *p) {   /* fixed patterns: '?' here is the wildcard */
    s->len[s->n] = (short)strlen(p);
    memcpy(s->p[s->n++], p, strlen(p));
}

int main(void) {
    static const unsigned char AB[] = { 'a', 'b', 'c', 0x00, 0xFF };
    static unsigned char pay[200][256];
    static int plen[200];
    set_t s;
    /* fixed edge cases: overlaps, prefixes/suffixes, wildcards at ends, hex bytes, duplicates, a later rule hitting first */
    memset(&s, 0, sizeof s);
    const char *fx[] = { "abcd", "abc", "bcd", "ab", "cd", "a?c", "?bc", "ab?", "a??d", "zz\xff\x01", "\x01\x02", "abcd",
                         "dcba", "b", "xyz?", "?q" };
    for (size_t i = 0; i < sizeof fx / sizeof *fx; i++) add(&s, fx[i]);
    const char *fp[] = { "", "a", "b", "ab", "abc", "abcd", "xabcdx", "dcba", "zz\xff\x01", "z\xff\x01", "xyz", "xyzw", "q",
                         "?q", "aXc", "a\x00\x00" "d", "\x01\x02\x03", "cdab", "bcd", "qqqq" };
    int nfp = (int)(sizeof fp / sizeof *fp);
    for (int j = 0; j < nfp; j++) { plen[j] = (int)strlen(fp[j]); memcpy(pay[j], fp[j], (size_t)plen[j]); }
    plen[15] = 4;   /* "a\0\0d" */
    compare(&s, pay, plen, nfp, "fixed");
    /* random: 500 sets of 1..64 patterns, 1..8 bytes, ~15% wildcards, each with >=1 literal byte */
    for (int it = 0; it < 500; it++) {
        memset(&s, 0, sizeof s);
        s.n = 1 + (int)(rnd() % MAXP);
        for (int i = 0; i < s.n; i++) {
            int len = 1 + (int)(rnd() % (it % 3 == 0 ? MAXL : 8)), lit = 0;
            for (int k = 0; k < len; k++) {
                int w = rnd() % 100 < 15;
                s.p[i][k] = w ? QUESTION_MARK_HEX : AB[rnd() % sizeof AB];
                lit += !w;
            }
            if (!lit) s.p[i][rnd() % len] = AB[rnd() % sizeof AB];
            s.len[i] = (short)len;
        }
        for (int j = 0; j < 200; j++) {
            plen[j] = (int)(rnd() % 64);
            for (int k = 0; k < plen[j]; k++) pay[j][k] = rnd() % 50 ? AB[rnd() % sizeof AB] : QUESTION_MARK_HEX;
        }
        for (int j = 0; j < 20 && s.n; j++) {   /* plant a pattern so matches are common */
            int i = (int)(rnd() % s.n);
            if (plen[j] + s.len[i] > 256) continue;
            for (int k = 0; k < s.len[i]; k++) pay[j][plen[j] + k] = s.p[i][k] == QUESTION_MARK_HEX ? 'c' : s.p[i][k];
            plen[j] += s.len[i];
        }
        char what[32];
        snprintf(what, sizeof what, "random set %d", it);
        compare(&s, pay, plen, 200, what);
    }
    fprintf(stderr, "ac_ids_equiv_test: %d/%d ok\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
