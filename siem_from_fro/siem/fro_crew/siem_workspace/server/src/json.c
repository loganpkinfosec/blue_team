/* json.c — strict RFC 8259 parser. OWNER: crew-3.
 * Single pass, recursive descent bounded by JSON_MAX_DEPTH (64), chunked arena (first chunk is
 * sized from the input so typical docs cost one malloc + one scratch vector). */
#include <math.h>
#include <stdio.h>
#include "json.h"

/* ---------- arena ---------- */
typedef struct chunk { struct chunk *next; size_t cap, used; } chunk;
#define CHUNK_HDR ((sizeof(chunk) + 15) & ~(size_t)15)
#define ARENA_MAX_CHUNK ((size_t)4 << 20)

struct json_doc { chunk *head; json_val root; };

typedef struct {
    const uint8_t *p, *end;
    json_doc *doc;
    chunk *cur;
    json_val *stk; size_t sp, scap;   /* scratch: children waiting for their container to close */
    uint32_t *ht; size_t htcap;       /* scratch: duplicate-key hash table */
} pctx;

static chunk *chunk_new(size_t payload) {
    if (payload > SIZE_MAX - CHUNK_HDR - 16) return NULL;
    chunk *c = (chunk *)malloc(CHUNK_HDR + payload);
    if (!c) return NULL;
    c->next = NULL; c->cap = payload; c->used = 0;
    return c;
}

static void *arena_alloc(pctx *x, size_t n, size_t align) {
    chunk *c = x->cur;
    size_t off = (c->used + (align - 1)) & ~(align - 1);
    if (SIEM_UNLIKELY(off > c->cap || n > c->cap - off)) {
        size_t sz = c->cap * 2;
        if (sz > ARENA_MAX_CHUNK) sz = ARENA_MAX_CHUNK;
        if (n > SIZE_MAX - 16) return NULL;
        if (sz < n + 16) sz = n + 16;
        chunk *nc = chunk_new(sz);
        if (!nc) return NULL;
        c->next = nc; /* kept after head so json_free walks head → ...; cur is the tail */
        x->cur = nc; c = nc; off = 0;
    }
    c->used = off + n;
    return (uint8_t *)c + CHUNK_HDR + off;
}

/* ---------- UTF-8 ---------- */
/* Length (1..4) of the valid sequence at p, 0 if invalid/truncated. Rejects overlongs,
 * surrogates (U+D800..DFFF) and > U+10FFFF. */
static inline unsigned utf8_seq(const uint8_t *p, const uint8_t *end) {
    uint8_t c = p[0];
    if (c < 0x80) return 1;
    size_t left = (size_t)(end - p);
    if (c >= 0xC2 && c <= 0xDF) return (left >= 2 && (p[1] & 0xC0) == 0x80) ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF) {
        if (left < 3) return 0;
        uint8_t lo = 0x80, hi = 0xBF;
        if (c == 0xE0) lo = 0xA0; else if (c == 0xED) hi = 0x9F;
        if (p[1] < lo || p[1] > hi || (p[2] & 0xC0) != 0x80) return 0;
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (left < 4) return 0;
        uint8_t lo = 0x80, hi = 0xBF;
        if (c == 0xF0) lo = 0x90; else if (c == 0xF4) hi = 0x8F;
        if (p[1] < lo || p[1] > hi || (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80) return 0;
        return 4;
    }
    return 0;
}

static inline uint8_t *utf8_put(uint8_t *o, uint32_t cp) {
    if (cp < 0x80) { *o++ = (uint8_t)cp; }
    else if (cp < 0x800) { *o++ = (uint8_t)(0xC0 | (cp >> 6)); *o++ = (uint8_t)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        *o++ = (uint8_t)(0xE0 | (cp >> 12)); *o++ = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        *o++ = (uint8_t)(0x80 | (cp & 0x3F));
    } else {
        *o++ = (uint8_t)(0xF0 | (cp >> 18)); *o++ = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
        *o++ = (uint8_t)(0x80 | ((cp >> 6) & 0x3F)); *o++ = (uint8_t)(0x80 | (cp & 0x3F));
    }
    return o;
}

/* SWAR: nonzero if any byte of the 8 is < 0x20, '"', '\\' or >= 0x80. */
#define ONES 0x0101010101010101ULL
#define HIGHS 0x8080808080808080ULL
static inline int swar_special(uint64_t x) {
    uint64_t lt20 = (x - ONES * 0x20) & ~x & HIGHS;
    uint64_t q = x ^ (ONES * 0x22), bs = x ^ (ONES * 0x5C);
    uint64_t zq = (q - ONES) & ~q & HIGHS, zb = (bs - ONES) & ~bs & HIGHS;
    return (lt20 | zq | zb | (x & HIGHS)) != 0;
}

/* ---------- scanner ---------- */
static inline void skip_ws(pctx *x) {
    const uint8_t *p = x->p, *e = x->end;
    while (p < e && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
    x->p = p;
}

static inline int hex4(const uint8_t *p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t c = p[i]; uint32_t d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -EINVAL;
        v = (v << 4) | d;
    }
    *out = v; return 0;
}

/* Parse a string starting at the opening quote; decoded copy goes to the arena (NUL-terminated). */
static int parse_string(pctx *x, const char **out, size_t *outlen) {
    const uint8_t *p = x->p + 1, *e = x->end, *start = p;
    /* pass 1: find the closing quote and validate; decoded length <= raw length */
    const uint8_t *q = p;
    int has_esc = 0;
    for (;;) {
        while (e - q >= 8) {
            uint64_t w; memcpy(&w, q, 8);
            if (swar_special(w)) break;
            q += 8;
        }
        if (q >= e) return -EINVAL;               /* unterminated */
        uint8_t c = *q;
        if (c == '"') break;
        if (c < 0x20) return -EINVAL;             /* raw control char */
        if (c == '\\') {
            has_esc = 1;
            if (e - q < 2) return -EINVAL;
            q += 2;                               /* escape detail validated in pass 2 */
            continue;
        }
        if (c >= 0x80) {
            unsigned l = utf8_seq(q, e);
            if (!l) return -EINVAL;
            q += l;
        } else q++;
    }
    size_t rawlen = (size_t)(q - start);
    uint8_t *o = (uint8_t *)arena_alloc(x, rawlen + 1, 1);
    if (!o) return -ENOMEM;
    if (!has_esc) {
        memcpy(o, start, rawlen);
        o[rawlen] = 0;
        *out = (const char *)o; *outlen = rawlen; x->p = q + 1;
        return 0;
    }
    uint8_t *w = o;
    p = start;
    while (p < q) {
        uint8_t c = *p;
        if (c != '\\') { *w++ = c; p++; continue; }   /* multi-byte seqs already validated */
        uint8_t k = p[1]; p += 2;
        switch (k) {
        case '"': *w++ = '"'; break;
        case '\\': *w++ = '\\'; break;
        case '/': *w++ = '/'; break;
        case 'b': *w++ = '\b'; break;
        case 'f': *w++ = '\f'; break;
        case 'n': *w++ = '\n'; break;
        case 'r': *w++ = '\r'; break;
        case 't': *w++ = '\t'; break;
        case 'u': {
            uint32_t cp;
            if (q - p < 4 || hex4(p, &cp) < 0) return -EINVAL;
            p += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                uint32_t lo;
                if (q - p < 6 || p[0] != '\\' || p[1] != 'u' || hex4(p + 2, &lo) < 0 ||
                    lo < 0xDC00 || lo > 0xDFFF) return -EINVAL;   /* lone high surrogate */
                p += 6;
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) return -EINVAL; /* lone low surrogate */
            w = utf8_put(w, cp);   /* \uXXXX (3 B max for BMP) <= 6 raw bytes; pair 4 B <= 12 raw */
            break;
        }
        default: return -EINVAL;
        }
    }
    *w = 0;
    *out = (const char *)o; *outlen = (size_t)(w - o); x->p = q + 1;
    return 0;
}

static int parse_number(pctx *x, json_val *v) {
    const uint8_t *p = x->p, *e = x->end, *s = p;
    int neg = 0;
    if (p < e && *p == '-') { neg = 1; p++; }
    if (p >= e) return -EINVAL;
    const uint8_t *ds = p;
    if (*p == '0') { p++; if (p < e && *p >= '0' && *p <= '9') return -EINVAL; }  /* leading zero */
    else if (*p >= '1' && *p <= '9') { while (p < e && *p >= '0' && *p <= '9') p++; }
    else return -EINVAL;
    size_t intdigits = (size_t)(p - ds);
    int simple = 1;
    if (p < e && *p == '.') {
        simple = 0; p++;
        if (p >= e || *p < '0' || *p > '9') return -EINVAL;
        while (p < e && *p >= '0' && *p <= '9') p++;
    }
    if (p < e && (*p == 'e' || *p == 'E')) {
        simple = 0; p++;
        if (p < e && (*p == '+' || *p == '-')) p++;
        if (p >= e || *p < '0' || *p > '9') return -EINVAL;
        while (p < e && *p >= '0' && *p <= '9') p++;
    }
    if (simple && intdigits <= 15) {          /* exact in a double: fast path */
        uint64_t m = 0;
        for (const uint8_t *d = ds; d < p; d++) m = m * 10 + (uint64_t)(*d - '0');
        v->u.num = neg ? -(double)m : (double)m;
        if (neg && m == 0) v->u.num = -0.0;
    } else {
        char tmp[1024];
        size_t len = (size_t)(p - s);
        if (len >= sizeof tmp) return -ERANGE;
        memcpy(tmp, s, len); tmp[len] = 0;
        char *endp;
        errno = 0;
        double d = strtod(tmp, &endp);
        if (endp != tmp + len || !isfinite(d)) return -ERANGE;   /* overflow → inf */
        v->u.num = d;
    }
    v->type = JSON_NUM;
    x->p = p;
    return 0;
}

static inline int scratch_push(pctx *x, const json_val *v) {
    if (SIEM_UNLIKELY(x->sp == x->scap)) {
        if (x->scap > SIZE_MAX / 2 / sizeof(json_val)) return -ENOMEM;
        size_t nc = x->scap ? x->scap * 2 : 64;
        json_val *ns = (json_val *)realloc(x->stk, nc * sizeof(json_val));
        if (!ns) return -ENOMEM;
        x->stk = ns; x->scap = nc;
    }
    x->stk[x->sp++] = *v;
    return 0;
}

static inline uint32_t fnv1a(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
    return h;
}

/* Detect duplicate keys among m[0..cnt). 0 ok, -EINVAL dup, -ENOMEM. */
static int check_dups(pctx *x, const json_val *m, size_t cnt) {
    if (cnt < 2) return 0;
    if (cnt <= 12) {
        for (size_t i = 1; i < cnt; i++)
            for (size_t j = 0; j < i; j++)
                if (m[i].klen == m[j].klen && memcmp(m[i].key, m[j].key, m[i].klen) == 0)
                    return -EINVAL;
        return 0;
    }
    size_t cap = 16;
    while (cap < cnt * 2) { if (cap > SIZE_MAX / 8) return -ENOMEM; cap <<= 1; }
    if (cap > x->htcap) {
        uint32_t *nh = (uint32_t *)realloc(x->ht, cap * sizeof(uint32_t));
        if (!nh) return -ENOMEM;
        x->ht = nh; x->htcap = cap;
    }
    memset(x->ht, 0, cap * sizeof(uint32_t));      /* slot = index+1, 0 = empty */
    for (size_t i = 0; i < cnt; i++) {
        size_t s = fnv1a(m[i].key, m[i].klen) & (cap - 1);
        while (x->ht[s]) {
            const json_val *o = &m[x->ht[s] - 1];
            if (o->klen == m[i].klen && memcmp(o->key, m[i].key, m[i].klen) == 0) return -EINVAL;
            s = (s + 1) & (cap - 1);
        }
        x->ht[s] = (uint32_t)(i + 1);
    }
    return 0;
}

static int parse_value(pctx *x, json_val *v, unsigned depth);

static int parse_container(pctx *x, json_val *v, unsigned depth, int is_obj) {
    if (depth >= JSON_MAX_DEPTH) return -E2BIG;
    uint8_t close = is_obj ? '}' : ']';
    size_t base = x->sp;
    int rc;
    x->p++;                      /* consume '[' or '{' */
    skip_ws(x);
    if (x->p < x->end && *x->p == close) { x->p++; goto done; }
    for (;;) {
        json_val child; memset(&child, 0, sizeof child);
        if (is_obj) {
            skip_ws(x);
            if (x->p >= x->end || *x->p != '"') return -EINVAL;
            const char *k; size_t kl;
            rc = parse_string(x, &k, &kl);
            if (rc) return rc;
            if (kl > UINT32_MAX) return -EINVAL;
            child.key = k; child.klen = (uint32_t)kl;
            skip_ws(x);
            if (x->p >= x->end || *x->p != ':') return -EINVAL;
            x->p++;
        }
        rc = parse_value(x, &child, depth + 1);
        if (rc) return rc;
        rc = scratch_push(x, &child);
        if (rc) return rc;
        skip_ws(x);
        if (x->p >= x->end) return -EINVAL;
        if (*x->p == ',') { x->p++; continue; }
        if (*x->p == close) { x->p++; break; }
        return -EINVAL;
    }
done:;
    size_t cnt = x->sp - base;
    json_val *items = NULL;
    if (cnt) {
        if (is_obj && (rc = check_dups(x, x->stk + base, cnt))) return rc;
        if (cnt > SIZE_MAX / sizeof(json_val)) return -ENOMEM;
        items = (json_val *)arena_alloc(x, cnt * sizeof(json_val), 8);
        if (!items) return -ENOMEM;
        memcpy(items, x->stk + base, cnt * sizeof(json_val));
    }
    x->sp = base;
    v->type = is_obj ? JSON_OBJ : JSON_ARR;
    v->len = cnt; v->u.items = items;
    return 0;
}

static inline int match_lit(pctx *x, const char *lit, size_t n) {
    if ((size_t)(x->end - x->p) < n || memcmp(x->p, lit, n) != 0) return 0;
    x->p += n;
    return 1;
}

static int parse_value(pctx *x, json_val *v, unsigned depth) {
    skip_ws(x);
    if (x->p >= x->end) return -EINVAL;
    switch (*x->p) {
    case '{': return parse_container(x, v, depth, 1);
    case '[': return parse_container(x, v, depth, 0);
    case '"': {
        int rc = parse_string(x, &v->u.str, &v->len);
        if (rc) return rc;
        v->type = JSON_STR; return 0;
    }
    case 't': if (!match_lit(x, "true", 4)) return -EINVAL; v->type = JSON_BOOL; v->b = 1; return 0;
    case 'f': if (!match_lit(x, "false", 5)) return -EINVAL; v->type = JSON_BOOL; v->b = 0; return 0;
    case 'n': if (!match_lit(x, "null", 4)) return -EINVAL; v->type = JSON_NULL; return 0;
    default: return parse_number(x, v);
    }
}

int json_parse(const char *s, size_t n, json_doc **out) {
    if (!out) return -EINVAL;
    *out = NULL;
    if (!s && n) return -EINVAL;
    size_t first = 4096;
    if (n < ((size_t)1 << 20)) first += n * 4;      /* typical docs: one chunk */
    else first = ARENA_MAX_CHUNK;
    chunk *c = chunk_new(first);
    if (!c) return -ENOMEM;
    /* doc header lives in its own tiny slot at the start of the first chunk */
    json_doc *d;
    pctx x; memset(&x, 0, sizeof x);
    x.cur = c;
    x.p = (const uint8_t *)s; x.end = x.p + n;
    d = (json_doc *)arena_alloc(&x, sizeof *d, 8);
    if (!d) { free(c); return -ENOMEM; }
    d->head = c;
    memset(&d->root, 0, sizeof d->root);
    x.doc = d;
    int rc = parse_value(&x, &d->root, 0);
    if (rc == 0) {
        skip_ws(&x);
        if (x.p != x.end) rc = -EINVAL;            /* trailing garbage */
    }
    free(x.stk); free(x.ht);
    if (rc) { json_free(d); return rc; }
    *out = d;
    return 0;
}

void json_free(json_doc *d) {
    if (!d) return;
    chunk *c = d->head;      /* d itself lives inside the head chunk: read the pointer first */
    while (c) { chunk *nx = c->next; free(c); c = nx; }
}

const json_val *json_root(const json_doc *d) { return d ? &d->root : NULL; }

const json_val *json_obj_get(const json_val *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJ || !key) return NULL;
    size_t kl = strlen(key);
    for (size_t i = 0; i < obj->len; i++) {
        const json_val *m = &obj->u.items[i];
        if (m->klen == kl && memcmp(m->key, key, kl) == 0) return m;
    }
    return NULL;
}

/* ---------- writer ---------- */
int json_write_str(buf_t *b, const char *s, size_t n) {
    static const char hexd[] = "0123456789abcdef";
    const uint8_t *p = (const uint8_t *)s, *e = p + n;
    int rc = buf_reserve(b, n + 2);
    if (rc) return rc;
    b->p[b->len++] = '"';
    while (p < e) {
        const uint8_t *run = p;
        while (p < e && *p >= 0x20 && *p != '"' && *p != '\\' && *p < 0x80) p++;
        if (p > run && (rc = buf_append(b, run, (size_t)(p - run)))) return rc;
        if (p >= e) break;
        uint8_t c = *p;
        if (c >= 0x80) {
            unsigned l = utf8_seq(p, e);
            if (l) { rc = buf_append(b, p, l); p += l; }
            else { rc = buf_append(b, "\xEF\xBF\xBD", 3); p++; }   /* U+FFFD */
            if (rc) return rc;
            continue;
        }
        char esc[6]; size_t el;
        switch (c) {
        case '"': esc[0] = '\\'; esc[1] = '"'; el = 2; break;
        case '\\': esc[0] = '\\'; esc[1] = '\\'; el = 2; break;
        case '\b': esc[0] = '\\'; esc[1] = 'b'; el = 2; break;
        case '\f': esc[0] = '\\'; esc[1] = 'f'; el = 2; break;
        case '\n': esc[0] = '\\'; esc[1] = 'n'; el = 2; break;
        case '\r': esc[0] = '\\'; esc[1] = 'r'; el = 2; break;
        case '\t': esc[0] = '\\'; esc[1] = 't'; el = 2; break;
        default:
            esc[0] = '\\'; esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
            esc[4] = hexd[c >> 4]; esc[5] = hexd[c & 15]; el = 6; break;
        }
        if ((rc = buf_append(b, esc, el))) return rc;
        p++;
    }
    return buf_append_byte(b, '"');
}
