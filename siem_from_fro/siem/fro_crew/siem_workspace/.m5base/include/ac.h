/* ac.h — atom-based Aho-Corasick engine. CONTRACT OWNER: Fro. IMPLEMENTER: crew-2 (server/src/ac.c).
 * Spec: /home/gaia/ids_aho_corasick_walkthrough.html (ids_speedtest.c engine 2), implemented as written,
 * with ONE deliberate change (user decision D16): wildcards live in a separate mask, not as byte 0x3F,
 * so a literal 0x3F ('?') byte is matchable. */
#ifndef SIEM_AC_H
#define SIEM_AC_H

#include "common.h"

#define AC_MAX_PATTERN 4096

/* One compiled pattern. mask[i] = 1 → bytes[i] must match; 0 → any byte (wildcard). */
typedef struct ac_rule { uint8_t *bytes; uint8_t *mask; uint16_t len; } ac_rule;

/* Compile user syntax (D17):
 *   hex:  "{ 41 41 ?? 11 42 }"  braces required, hex pairs case-insensitive, "??" = wildcard, whitespace optional
 *   text: anything else, taken literally byte-for-byte, except "?" = wildcard, "\?" = literal '?', "\\" = '\'
 * len 1..AC_MAX_PATTERN. On error returns -EINVAL, *out untouched (no leak), and writes a short reason to err. */
int  ac_pattern_compile(const char *src, size_t n, ac_rule *out, char *err, size_t errn);
void ac_rule_free(ac_rule *r);

/* Immutable after ac_build(); safe to scan from many threads at once. Copies what it needs from rules[]. */
typedef struct ac_automaton ac_automaton;
int  ac_build(const ac_rule *rules, int nrules, ac_automaton **out);   /* nrules 0 is valid (matches nothing) */
void ac_free(ac_automaton *a);
int  ac_nrules(const ac_automaton *a);

/* Per-thread scan state (the walkthrough's stamp[] + packet counter). NEVER share between threads. */
typedef struct ac_scratch ac_scratch;
int  ac_scratch_new(const ac_automaton *a, ac_scratch **out);
void ac_scratch_free(ac_scratch *s);

/* Called once per matching rule per ac_scan call (dedup via stamp). start = offset where the rule begins.
 * Return nonzero to stop the scan early. */
typedef int (*ac_hit_fn)(int rule_idx, size_t start, void *ud);
/* Returns number of hits reported (>= 0), or < 0 on error (e.g. scratch built for another automaton → -EINVAL). */
int  ac_scan(const ac_automaton *a, ac_scratch *s, const uint8_t *data, size_t n, ac_hit_fn cb, void *ud);

#endif
