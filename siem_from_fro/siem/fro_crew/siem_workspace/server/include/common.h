/* common.h — shared primitives. OWNER: Fro (captain). Contract file: do not edit without
 * a PLAN.md decision. All modules include this. Header-only, static inline. */
#ifndef SIEM_COMMON_H
#define SIEM_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define SIEM_LIKELY(x)   __builtin_expect(!!(x), 1)
#define SIEM_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define SIEM_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* Return convention for every fallible function in the project:
 *   0 on success, negative errno-style code on failure (-EINVAL, -ENOMEM, -EIO, ...).
 * Never abort() on bad input; only on broken internal invariants. */

/* Non-owning string view. Not NUL-terminated unless stated. */
typedef struct { const char *p; size_t n; } str_t;

static inline str_t str_from_cstr(const char *s) { str_t v = { s, s ? strlen(s) : 0 }; return v; }
static inline int str_eq(str_t a, const char *lit) {
    size_t n = strlen(lit);
    return a.n == n && memcmp(a.p, lit, n) == 0;
}

/* Growable byte buffer. Zero-initialise ({0}) before use; buf_free() after. */
typedef struct { uint8_t *p; size_t len, cap; } buf_t;

#define BUF_MAX ((size_t)1 << 30) /* hard ceiling: 1 GiB, defends against runaway growth */

static inline int buf_reserve(buf_t *b, size_t extra) {
    if (SIEM_UNLIKELY(extra > BUF_MAX || b->len > BUF_MAX - extra)) return -ENOMEM;
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256;
    while (ncap < need) ncap *= 2;
    uint8_t *np = (uint8_t *)realloc(b->p, ncap);
    if (SIEM_UNLIKELY(!np)) return -ENOMEM;
    b->p = np; b->cap = ncap;
    return 0;
}
static inline int buf_append(buf_t *b, const void *d, size_t n) {
    int rc = buf_reserve(b, n);
    if (SIEM_UNLIKELY(rc)) return rc;
    if (n) memcpy(b->p + b->len, d, n);
    b->len += n;
    return 0;
}
static inline int buf_append_str(buf_t *b, const char *s) { return buf_append(b, s, strlen(s)); }
static inline int buf_append_byte(buf_t *b, uint8_t c) { return buf_append(b, &c, 1); }
static inline void buf_reset(buf_t *b) { b->len = 0; }
static inline void buf_free(buf_t *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }

/* Wipe secrets so the compiler cannot elide it. */
static inline void secure_zero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#endif /* SIEM_COMMON_H */
