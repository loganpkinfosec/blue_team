/* ac.c — atom-based Aho-Corasick, ids_aho_corasick_walkthrough.html "as written" + D16 (separate wildcard mask),
 * stamp[] per thread (ac_scratch), bounds/overflow checks. */
#include "ac.h"
#include <stdio.h>
#include <limits.h>

typedef struct { int fchild, nsib, fail, dict, out, dense; uint8_t ch; } ac_state;

struct ac_automaton {
    int nrules, nstates, ndense, nwild;
    ac_state *S;
    int (*dtab)[256];
    uint16_t *atom_off, *atom_len, *rlen;
    int *out_next, *wild;
    uint8_t **rbytes, **rmask;   /* point into blob */
    uint8_t *blob;
};

struct ac_scratch { const ac_automaton *a; uint32_t *stamp; uint32_t pkt; };

static inline int ac_child(const ac_automaton *a, int s, int c) {
    const ac_state *S = a->S;
    if (S[s].dense >= 0) return a->dtab[S[s].dense][c];
    for (int u = S[s].fchild; u >= 0; u = S[u].nsib) if (S[u].ch == c) return u;
    return -1;
}

static inline int rule_matches_here(const uint8_t *d, const uint8_t *b, const uint8_t *m, size_t len) {
    for (size_t j = 0; j < len; j++) if (m[j] && d[j] != b[j]) return 0;
    return 1;
}

static int seterr(char *err, size_t errn, const char *msg) {
    if (err && errn) snprintf(err, errn, "%s", msg);
    return -EINVAL;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int ac_pattern_compile(const char *src, size_t n, ac_rule *out, char *err, size_t errn) {
    if (!src || !out) return seterr(err, errn, "bad arguments");
    if (n == 0) return seterr(err, errn, "empty pattern");
    uint8_t *b = malloc(n), *m = malloc(n);   /* output never longer than input */
    if (!b || !m) { free(b); free(m); if (err && errn) snprintf(err, errn, "out of memory"); return -ENOMEM; }
    size_t k = 0;
    const char *why = NULL;
    if (src[0] == '{') {
        size_t i = 1, e = n;
        while (e > 1 && (src[e - 1] == ' ' || src[e - 1] == '\t' || src[e - 1] == '\n' || src[e - 1] == '\r')) e--;
        if (e < 2 || src[e - 1] != '}') why = "hex pattern needs closing }";
        else e--;
        while (!why && i < e) {
            char c = src[i];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { i++; continue; }
            if (i + 1 >= e) { why = "odd number of hex digits"; break; }
            if (c == '?' && src[i + 1] == '?') { b[k] = 0; m[k++] = 0; i += 2; continue; }
            int h = hexval(c), l = hexval(src[i + 1]);
            if (h < 0 || l < 0) { why = "invalid hex digit"; break; }
            b[k] = (uint8_t)(h << 4 | l); m[k++] = 1; i += 2;
            if (k > AC_MAX_PATTERN) { why = "pattern too long"; break; }
        }
    } else {
        for (size_t i = 0; i < n; i++) {
            uint8_t c = (uint8_t)src[i];
            if (c == '\\' && i + 1 < n && (src[i + 1] == '?' || src[i + 1] == '\\')) { b[k] = (uint8_t)src[++i]; m[k++] = 1; }
            else if (c == '?') { b[k] = 0; m[k++] = 0; }
            else { b[k] = c; m[k++] = 1; }
        }
    }
    if (!why && k == 0) why = "empty pattern";
    if (!why && k > AC_MAX_PATTERN) why = "pattern too long";
    if (why) { free(b); free(m); return seterr(err, errn, why); }
    out->bytes = b; out->mask = m; out->len = (uint16_t)k;
    return 0;
}

void ac_rule_free(ac_rule *r) {
    if (!r) return;
    free(r->bytes); free(r->mask);
    r->bytes = r->mask = NULL; r->len = 0;
}

void ac_free(ac_automaton *a) {
    if (!a) return;
    free(a->S); free(a->dtab); free(a->atom_off); free(a->atom_len); free(a->rlen);
    free(a->out_next); free(a->wild); free(a->rbytes); free(a->rmask); free(a->blob);
    free(a);
}

int ac_build(const ac_rule *rules, int nrules, ac_automaton **out) {
    if (!out || nrules < 0 || (nrules && !rules) || nrules > (1 << 24)) return -EINVAL;
    size_t blobn = 0;
    for (int r = 0; r < nrules; r++) {
        if (!rules[r].bytes || !rules[r].mask || rules[r].len == 0 || rules[r].len > AC_MAX_PATTERN) return -EINVAL;
        blobn += 2 * (size_t)rules[r].len;
    }
    size_t nr = (size_t)nrules ? (size_t)nrules : 1;
    ac_automaton *a = calloc(1, sizeof *a);
    if (!a) return -ENOMEM;
    a->nrules = nrules;
    a->atom_off = malloc(nr * 2); a->atom_len = malloc(nr * 2); a->rlen = malloc(nr * 2);
    a->out_next = malloc(nr * sizeof(int)); a->wild = malloc(nr * sizeof(int));
    a->rbytes = malloc(nr * sizeof(uint8_t *)); a->rmask = malloc(nr * sizeof(uint8_t *));
    a->blob = malloc(blobn ? blobn : 1);
    int *cur = malloc(nr * sizeof(int));
    if (!a->atom_off || !a->atom_len || !a->rlen || !a->out_next || !a->wild || !a->rbytes || !a->rmask || !a->blob || !cur)
        goto nomem;

    size_t total = 1, bo = 0;
    int maxlen = 0;
    for (int r = 0; r < nrules; r++) {
        const ac_rule *R = &rules[r];
        int best = 0, best_off = 0, run = 0;
        for (int b = 0; b < R->len; b++) {
            run = R->mask[b] ? run + 1 : 0;
            if (run > best) { best = run; best_off = b - run + 1; }
        }
        a->atom_off[r] = (uint16_t)best_off; a->atom_len[r] = (uint16_t)best; a->rlen[r] = R->len;
        total += (size_t)best;
        if (best > maxlen) maxlen = best;
        if (best == 0) a->wild[a->nwild++] = r;
        a->rbytes[r] = a->blob + bo; memcpy(a->rbytes[r], R->bytes, R->len); bo += R->len;
        a->rmask[r] = a->blob + bo;  memcpy(a->rmask[r], R->mask, R->len);   bo += R->len;
        for (int b = 0; b < R->len; b++) a->rmask[r][b] = R->mask[b] ? 1 : 0;
    }
    if (total > (size_t)INT_MAX / sizeof(ac_state)) { free(cur); ac_free(a); return -ENOMEM; }
    ac_state *S = malloc(total * sizeof *S);
    int *nkids = calloc(total, sizeof(int));
    if (!S || !nkids) { free(S); free(nkids); goto nomem; }
    a->S = S;
    S[0] = (ac_state){-1, -1, 0, 0, -1, -1, 0};
    int nstates = 1;
    for (int r = 0; r < nrules; r++) cur[r] = 0;
    for (int d = 0; d < maxlen; d++) {
        for (int r = 0; r < nrules; r++) {
            if (a->atom_len[r] <= d) continue;
            int s = cur[r], c = a->rbytes[r][a->atom_off[r] + d], u = -1;
            for (int v = S[s].fchild; v >= 0; v = S[v].nsib) if (S[v].ch == c) { u = v; break; }
            if (u < 0) {
                u = nstates++;   /* nstates <= total by construction */
                S[u] = (ac_state){-1, S[s].fchild, 0, 0, -1, -1, (uint8_t)c};
                S[s].fchild = u;
                nkids[s]++;
            }
            cur[r] = u;
        }
    }
    for (int r = 0; r < nrules; r++) {
        a->out_next[r] = -1;
        if (a->atom_len[r] > 0) { a->out_next[r] = S[cur[r]].out; S[cur[r]].out = r; }
    }
    int ndense = 0;
    for (int s = 0; s < nstates; s++) if (s == 0 || nkids[s] > 4) ndense++;
    a->nstates = nstates; a->ndense = ndense;
    a->dtab = malloc((size_t)ndense * sizeof *a->dtab);
    if (!a->dtab) { free(nkids); goto nomem; }
    int d = 0;
    for (int s = 0; s < nstates; s++) {
        if (s != 0 && nkids[s] <= 4) continue;
        for (int c = 0; c < 256; c++) a->dtab[d][c] = -1;
        for (int u = S[s].fchild; u >= 0; u = S[u].nsib) a->dtab[d][S[u].ch] = u;
        S[s].dense = d++;
    }
    free(nkids);
    for (int c = 0; c < 256; c++) if (a->dtab[0][c] < 0) a->dtab[0][c] = 0;   /* root never fails */

    /* BFS order == index order (inserted depth by depth), so parent fail is final before the child's */
    for (int s = 0; s < nstates; s++) {
        for (int u = S[s].fchild; u >= 0; u = S[u].nsib) {
            if (s == 0) { S[u].fail = 0; continue; }
            int f = S[s].fail, g;
            while ((g = ac_child(a, f, S[u].ch)) < 0) f = S[f].fail;
            S[u].fail = g;
        }
    }
    for (int s = 1; s < nstates; s++) {
        int f = S[s].fail;
        S[s].dict = S[f].out >= 0 ? f : S[f].dict;
    }
    free(cur);
    ac_state *shr = realloc(S, (size_t)nstates * sizeof *S);   /* shrink; failure is harmless */
    if (shr) a->S = shr;
    *out = a;
    return 0;
nomem:
    free(cur); ac_free(a);
    return -ENOMEM;
}

int ac_nrules(const ac_automaton *a) { return a ? a->nrules : 0; }

int ac_scratch_new(const ac_automaton *a, ac_scratch **out) {
    if (!a || !out) return -EINVAL;
    ac_scratch *s = calloc(1, sizeof *s);
    if (!s) return -ENOMEM;
    s->stamp = calloc(a->nrules ? (size_t)a->nrules : 1, sizeof(uint32_t));
    if (!s->stamp) { free(s); return -ENOMEM; }
    s->a = a;
    *out = s;
    return 0;
}

void ac_scratch_free(ac_scratch *s) {
    if (!s) return;
    free(s->stamp); free(s);
}

int ac_scan(const ac_automaton *a, ac_scratch *sc, const uint8_t *data, size_t n, ac_hit_fn cb, void *ud) {
    if (!a || !sc || sc->a != a || (n && !data)) return -EINVAL;
    if (++sc->pkt == 0) {   /* counter wrapped: stale stamps could equal it */
        memset(sc->stamp, 0, (size_t)(a->nrules ? a->nrules : 1) * sizeof(uint32_t));
        sc->pkt = 1;
    }
    const uint32_t p = sc->pkt;
    uint32_t *stamp = sc->stamp;
    const ac_state *S = a->S;
    int hits = 0;
    for (int w = 0; w < a->nwild; w++) {
        int r = a->wild[w];
        if (a->rlen[r] <= n) {
            stamp[r] = p; hits++;
            if (cb && cb(r, 0, ud)) return hits;
        }
    }
    int s = 0;
    for (size_t i = 0; i < n; i++) {
        int g;
        while ((g = ac_child(a, s, data[i])) < 0) s = S[s].fail;
        s = g;
        for (int t = S[s].out >= 0 ? s : S[s].dict; t; t = S[t].dict) {
            for (int r = S[t].out; r >= 0; r = a->out_next[r]) {
                size_t back = (size_t)a->atom_len[r] + a->atom_off[r];   /* i+1 >= atom_len always; back may exceed i+1 */
                if (back > i + 1) continue;
                size_t start = i + 1 - back, len = a->rlen[r];
                if (len > n - start || stamp[r] == p) continue;
                if (rule_matches_here(data + start, a->rbytes[r], a->rmask[r], len)) {
                    stamp[r] = p; hits++;
                    if (cb && cb(r, start, ud)) return hits;
                }
            }
        }
    }
    return hits;
}
