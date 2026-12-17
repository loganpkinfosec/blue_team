/* ac_bench — 20k synthetic rules (len 4..32, ~20% with ??): build time, states, memory, single-thread scan MB/s.
 * Includes ac.c directly to read the state count. Build: make -C tests/bench ac_bench */
#include "../../server/src/ac.c"
#include <stdio.h>
#include <time.h>
#include <malloc.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng >> 16); }
static int hits;
static int cb(int r, size_t s, void *u) { (void)r; (void)s; (void)u; hits++; return 0; }

int main(void) {
    enum { NR = 20000 };
    ac_rule *R = calloc(NR, sizeof *R);
    if (!R) return 1;
    for (int i = 0; i < NR; i++) {
        size_t len = 4 + rnd() % 29;
        R[i].bytes = malloc(len); R[i].mask = malloc(len); R[i].len = (uint16_t)len;
        if (!R[i].bytes || !R[i].mask) return 1;
        for (size_t j = 0; j < len; j++) { R[i].bytes[j] = (uint8_t)(rnd() & 0xFF); R[i].mask[j] = 1; }
        if (i % 5 == 0) { size_t w = 2, at = rnd() % (len - w + 1); memset(R[i].mask + at, 0, w); }
    }
    size_t before = mallinfo2().uordblks + mallinfo2().hblkhd;
    double t0 = now();
    ac_automaton *a;
    if (ac_build(R, NR, &a)) { fputs("build failed\n", stderr); return 1; }
    double tb = now() - t0;
    size_t mem = mallinfo2().uordblks + mallinfo2().hblkhd - before;
    printf("rules=%d build=%.1f ms states=%d dense=%d memory=%.1f MiB\n", NR, tb * 1e3, a->nstates, a->ndense, mem / 1048576.0);
    ac_scratch *s;
    if (ac_scratch_new(a, &s)) return 1;
    size_t sizes[] = { 512, 65536 };
    for (int k = 0; k < 2; k++) {
        size_t n = sizes[k];
        uint8_t *d = malloc(n);
        if (!d) return 1;
        for (size_t i = 0; i < n; i++) d[i] = (uint8_t)(rnd() & 0xFF);
        size_t iters = (256u << 20) / n, bytes = 0;
        hits = 0; t0 = now();
        for (size_t i = 0; i < iters; i++) { if (ac_scan(a, s, d, n, cb, NULL) < 0) return 1; bytes += n; }
        double dt = now() - t0;
        printf("payload %6zu B: %8.1f MB/s  (%zu scans, %d hits)\n", n, bytes / dt / 1e6, iters, hits);
        free(d);
    }
    ac_scratch_free(s); ac_free(a);
    for (int i = 0; i < NR; i++) ac_rule_free(&R[i]);
    free(R);
    return 0;
}
