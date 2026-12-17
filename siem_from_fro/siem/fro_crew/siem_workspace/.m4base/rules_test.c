/* rules_test.c — snapshot publish/acquire/release refcount and swap. OWNER: crew-1. */
#include "rules.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int publish_one(const char *pat, const char *name) {
    ac_rule r;
    char err[64];
    ac_automaton *a = NULL;
    rule_meta *m = calloc(1, sizeof *m);
    if (!m || ac_pattern_compile(pat, strlen(pat), &r, err, sizeof err) != 0) return -1;
    int rc = ac_build(&r, 1, &a);
    ac_rule_free(&r);
    if (rc != 0) return rc;
    snprintf(m->name, sizeof m->name, "%s", name);
    return rules_publish(a, m, 1);
}

static int hit(int i, size_t s, void *ud) { (void)i; (void)s; (*(int *)ud)++; return 0; }

int main(void) {
    CHECK(rules_acquire() == NULL && !rules_loaded());
    CHECK(rules_cat_bit("web", 3) != 0 || rules_cat_bit("nope", 4) == 0);
    CHECK(publish_one("abc", "one") == 0);
    uint64_t g1 = rules_gen();
    rules_snap *old = rules_acquire();
    CHECK(old && old->n == 1 && rules_count() == 1 && rules_loaded());
    CHECK(publish_one("{ 41 ?? }", "two") == 0);          /* swap while `old` is still held */
    CHECK(rules_gen() != g1);
    rules_snap *cur = rules_acquire();
    CHECK(cur && cur != old && !strcmp(cur->meta[0].name, "two") && !strcmp(old->meta[0].name, "one"));
    ac_scratch *sc = NULL;
    int n = 0;
    CHECK(ac_scratch_new(old->ac, &sc) == 0);
    CHECK(ac_scan(old->ac, sc, (const uint8_t *)"xxabcxx", 7, hit, &n) == 1 && n == 1);   /* old snapshot still usable */
    ac_scratch_free(sc);
    rules_release(old);                                    /* frees the old one */
    rules_release(cur);
    rules_fini();
    CHECK(rules_acquire() == NULL);
    fprintf(stderr, "rules_test: %d/%d ok\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}
