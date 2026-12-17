/* query.c — "simple" search language (query.h). OR of AND-groups; each group is a mask over <= 64 compiled terms. */
#include "query.h"
#include <ctype.h>
#include <stdio.h>
#include <strings.h>

#define SQ_MAX_TERMS 64
#define SQ_MAX_QUERY 8192

struct sq_query {
    int      nt, ng;
    ac_rule  terms[SQ_MAX_TERMS];
    uint64_t grp[SQ_MAX_TERMS];   /* a group holds >= 1 term, so ng <= nt <= 64 */
};

static int fail(char *err, size_t errn, const char *msg) {
    if (err && errn) snprintf(err, errn, "%s", msg);
    return -EINVAL;
}

int sq_parse(const char *s, size_t n, sq_query **out, char *err, size_t errn) {
    if (!s || !out) return fail(err, errn, "bad arguments");
    if (n > SQ_MAX_QUERY) return fail(err, errn, "query too long");
    sq_query *q = calloc(1, sizeof *q);
    char *tmp = malloc(n + 1);                 /* unescaped quoted text never grows */
    if (!q || !tmp) { free(q); free(tmp); return -ENOMEM; }

    int rc = 0, need = 1;                      /* need: a term must come next (start, after AND/OR) */
    uint64_t cur = 0;
    size_t i = 0;
    while (i < n) {
        if (isspace((unsigned char)s[i])) { i++; continue; }
        const char *w; size_t wl, tl = 0;
        if (s[i] == '"') {
            i++;
            for (;; i++) {
                if (i >= n) { rc = fail(err, errn, "unterminated quote"); goto done; }
                if (s[i] == '"') { i++; break; }
                if (s[i] == '\\' && i + 1 < n) {
                    /* \" -> ", everything else (\\, \?) is kept for ac_pattern_compile */
                    if (s[i + 1] != '"') tmp[tl++] = s[i];
                    i++;
                }
                tmp[tl++] = s[i];
            }
            w = tmp; wl = tl;
        } else {
            size_t st = i;
            if (s[i] == '{') {                 /* hex pattern may contain spaces: take it whole */
                while (i < n && s[i] != '}') i++;
                if (i < n) i++;
            }
            while (i < n && !isspace((unsigned char)s[i])) i++;
            w = s + st; wl = i - st;
            if (wl == 3 && strncasecmp(w, "AND", 3) == 0) {
                if (need) { rc = fail(err, errn, "AND needs a term before it"); goto done; }
                need = 1; continue;
            }
            if (wl == 2 && strncasecmp(w, "OR", 2) == 0) {
                if (need) { rc = fail(err, errn, "OR needs a term before it"); goto done; }
                q->grp[q->ng++] = cur; cur = 0; need = 1; continue;
            }
        }
        if (q->nt == SQ_MAX_TERMS) { rc = fail(err, errn, "too many terms (max 64)"); goto done; }
        if (ac_pattern_compile(w, wl, &q->terms[q->nt], err, errn) < 0) { rc = -EINVAL; goto done; }
        cur |= (uint64_t)1 << q->nt++;
        need = 0;
    }
    if (need) { rc = fail(err, errn, q->nt ? "dangling AND/OR" : "empty query"); goto done; }
    q->grp[q->ng++] = cur;
done:
    free(tmp);
    if (rc < 0) { sq_free(q); return rc; }
    *out = q;
    return 0;
}

int sq_nterms(const sq_query *q) { return q->nt; }
const ac_rule *sq_terms(const sq_query *q) { return q->terms; }

int sq_eval(const sq_query *q, uint64_t matched) {
    for (int g = 0; g < q->ng; g++)
        if ((q->grp[g] & matched) == q->grp[g]) return 1;
    return 0;
}

void sq_free(sq_query *q) {
    if (!q) return;
    for (int i = 0; i < q->nt; i++) ac_rule_free(&q->terms[i]);
    free(q);
}
