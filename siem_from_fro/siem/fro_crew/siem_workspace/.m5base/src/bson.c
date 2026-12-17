/* bson.c — BSON builder/reader. OWNER: crew-2. See bson.h. */
#include "bson.h"
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include <sys/random.h>

/* ---------- little-endian helpers ---------- */
static inline uint32_t rd32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}
static inline uint64_t rd64(const uint8_t *p) {
    uint64_t v; memcpy(&v, p, 8);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    return v;
}
static inline void wr32(uint8_t *p, uint32_t v) {
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    memcpy(p, &v, 4);
}

/* ---------- builder ---------- */
static inline void b_fail(bson_t *d, int e) { if (!d->err) d->err = e; }

void bson_init(bson_t *d) {
    memset(d, 0, sizeof *d);
    static const uint8_t hdr[4] = {0, 0, 0, 0};
    int rc = buf_append(&d->b, hdr, 4);
    if (rc) d->err = rc;
}

void bson_free(bson_t *d) { buf_free(&d->b); d->depth = 0; }

/* type byte + key + NUL. */
static int b_key(bson_t *d, int type, const char *key) {
    if (d->err) return d->err;
    if (d->depth < 0 || !key) { b_fail(d, -EINVAL); return d->err; }
    size_t kl = strlen(key); /* embedded NUL impossible: C string */
    int rc = buf_reserve(&d->b, kl + 2);
    if (rc) { b_fail(d, rc); return d->err; }
    d->b.p[d->b.len++] = (uint8_t)type;
    memcpy(d->b.p + d->b.len, key, kl + 1);
    d->b.len += kl + 1;
    return 0;
}
static inline void b_put(bson_t *d, const void *p, size_t n) {
    int rc = buf_append(&d->b, p, n);
    if (rc) b_fail(d, rc);
}
static inline void b_put32(bson_t *d, uint32_t v) { uint8_t t[4]; wr32(t, v); b_put(d, t, 4); }
static inline void b_put64(bson_t *d, uint64_t v) {
    uint8_t t[8]; v = (uint64_t)v;
    uint32_t lo = (uint32_t)v, hi = (uint32_t)(v >> 32);
    wr32(t, lo); wr32(t + 4, hi); b_put(d, t, 8);
}

void bson_append_utf8(bson_t *d, const char *key, const char *v, size_t n) {
    if (b_key(d, BSON_T_UTF8, key)) return;
    if (n > BSON_MAX_DOC || (n && !v)) { b_fail(d, -EINVAL); return; }
    b_put32(d, (uint32_t)(n + 1));
    b_put(d, v, n);
    b_put(d, "", 1);
}
void bson_append_cstr(bson_t *d, const char *key, const char *v) {
    bson_append_utf8(d, key, v ? v : "", v ? strlen(v) : 0);
}
void bson_append_int32(bson_t *d, const char *key, int32_t v) {
    if (b_key(d, BSON_T_INT32, key)) return;
    b_put32(d, (uint32_t)v);
}
void bson_append_int64(bson_t *d, const char *key, int64_t v) {
    if (b_key(d, BSON_T_INT64, key)) return;
    b_put64(d, (uint64_t)v);
}
void bson_append_double(bson_t *d, const char *key, double v) {
    if (b_key(d, BSON_T_DOUBLE, key)) return;
    uint64_t u; memcpy(&u, &v, 8); b_put64(d, u);
}
void bson_append_bool(bson_t *d, const char *key, int v) {
    if (b_key(d, BSON_T_BOOL, key)) return;
    uint8_t c = v ? 1 : 0; b_put(d, &c, 1);
}
void bson_append_null(bson_t *d, const char *key) { b_key(d, BSON_T_NULL, key); }
void bson_append_datetime(bson_t *d, const char *key, int64_t ms) {
    if (b_key(d, BSON_T_DATETIME, key)) return;
    b_put64(d, (uint64_t)ms);
}
void bson_append_binary(bson_t *d, const char *key, uint8_t subtype, const void *p, size_t n) {
    if (b_key(d, BSON_T_BINARY, key)) return;
    if (n > BSON_MAX_DOC || (n && !p)) { b_fail(d, -EINVAL); return; }
    b_put32(d, (uint32_t)n);
    b_put(d, &subtype, 1);
    b_put(d, p, n);
}
void bson_append_oid(bson_t *d, const char *key, const uint8_t oid[12]) {
    if (b_key(d, BSON_T_OID, key)) return;
    b_put(d, oid, 12);
}

static void b_begin(bson_t *d, int type, const char *key) {
    if (b_key(d, type, key)) return;
    if (d->depth >= (int)SIEM_ARRAY_LEN(d->stack)) { b_fail(d, -E2BIG); return; }
    d->stack[d->depth++] = d->b.len;
    b_put32(d, 0);
}
static void b_end(bson_t *d) {
    if (d->err) return;
    if (d->depth <= 0) { b_fail(d, -EINVAL); return; }
    b_put(d, "", 1);
    if (d->err) return;
    size_t off = d->stack[--d->depth];
    size_t n = d->b.len - off;
    if (n > BSON_MAX_DOC) { b_fail(d, -E2BIG); return; }
    wr32(d->b.p + off, (uint32_t)n);
}
void bson_append_doc_begin(bson_t *d, const char *key) { b_begin(d, BSON_T_DOC, key); }
void bson_append_doc_end(bson_t *d) { b_end(d); }
void bson_append_array_begin(bson_t *d, const char *key) { b_begin(d, BSON_T_ARRAY, key); }
void bson_append_array_end(bson_t *d) { b_end(d); }

void bson_append_raw_doc(bson_t *d, const char *key, int type, const uint8_t *doc, size_t len) {
    if (type != BSON_T_DOC && type != BSON_T_ARRAY) { b_fail(d, -EINVAL); return; }
    if (bson_validate(doc, len)) { b_fail(d, -EBADMSG); return; }
    if (b_key(d, type, key)) return;
    b_put(d, doc, len);
}

int bson_finish(bson_t *d) {
    if (d->err) return d->err;
    if (d->depth < 0) return 0;          /* already finished */
    if (d->depth != 0) { d->err = -EINVAL; return d->err; }
    b_put(d, "", 1);
    if (d->err) return d->err;
    if (d->b.len > BSON_MAX_DOC) { d->err = -E2BIG; return d->err; }
    wr32(d->b.p, (uint32_t)d->b.len);
    d->depth = -1;
    return 0;
}

/* ---------- ObjectId ---------- */
static pthread_once_t oid_once = PTHREAD_ONCE_INIT;
static uint8_t oid_rand[5];
static uint32_t oid_ctr;
static int oid_ok;
static void oid_init(void) {
    uint8_t r[8];
    size_t got = 0;
    while (got < sizeof r) {
        ssize_t n = getrandom(r + got, sizeof r - got, 0);
        if (n < 0) { if (errno == EINTR) continue; return; }
        got += (size_t)n;
    }
    memcpy(oid_rand, r, 5);
    oid_ctr = ((uint32_t)r[5] << 16 | (uint32_t)r[6] << 8 | r[7]) & 0xFFFFFF;
    oid_ok = 1;
}
int bson_oid_generate(uint8_t oid[12]) {
    pthread_once(&oid_once, oid_init);
    if (!oid_ok) return -EIO;
    uint32_t t = (uint32_t)time(NULL);
    uint32_t c = __atomic_fetch_add(&oid_ctr, 1, __ATOMIC_RELAXED) & 0xFFFFFF;
    oid[0] = (uint8_t)(t >> 24); oid[1] = (uint8_t)(t >> 16); oid[2] = (uint8_t)(t >> 8); oid[3] = (uint8_t)t;
    memcpy(oid + 4, oid_rand, 5);
    oid[9] = (uint8_t)(c >> 16); oid[10] = (uint8_t)(c >> 8); oid[11] = (uint8_t)c;
    return 0;
}
void bson_oid_to_hex(const uint8_t oid[12], char out[25]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 12; i++) { out[2 * i] = hx[oid[i] >> 4]; out[2 * i + 1] = hx[oid[i] & 15]; }
    out[24] = 0;
}
static inline int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int bson_oid_from_hex(const char *hex, size_t n, uint8_t oid[12]) {
    if (!hex || n != 24) return -EINVAL;
    for (int i = 0; i < 12; i++) {
        int a = hexv(hex[2 * i]), b = hexv(hex[2 * i + 1]);
        if (a < 0 || b < 0) return -EINVAL;
        oid[i] = (uint8_t)(a << 4 | b);
    }
    return 0;
}

/* ---------- reader ---------- */
int bson_iter_init(bson_iter *it, const uint8_t *doc, size_t len) {
    memset(it, 0, sizeof *it);
    if (!doc || len < 5 || len > BSON_MAX_DOC) return -EBADMSG;
    if (rd32(doc) != len || doc[len - 1] != 0) return -EBADMSG;
    it->p = doc + 4;
    it->end = doc + len - 1;
    return 0;
}

/* Size of a length-prefixed string (len incl. NUL) at p; 0 on error. Returns total bytes. */
static inline int str_span(const uint8_t *p, const uint8_t *end, size_t *total) {
    if ((size_t)(end - p) < 4) return -1;
    uint32_t l = rd32(p);
    if (l < 1 || (size_t)(end - p) - 4 < l || p[4 + l - 1] != 0) return -1;
    *total = 4 + (size_t)l;
    return 0;
}

int bson_iter_next(bson_iter *it) {
    if (it->p == it->end) return 0;
    if (it->p > it->end) return -EBADMSG;
    const uint8_t *p = it->p, *end = it->end;
    int type = *p++;
    const uint8_t *nul = memchr(p, 0, (size_t)(end - p));
    if (!nul) return -EBADMSG;
    const char *key = (const char *)p;
    p = nul + 1;
    size_t avail = (size_t)(end - p), vl = 0;
    switch (type) {
    case BSON_T_DOUBLE: case BSON_T_DATETIME: case BSON_T_INT64: case BSON_T_TIMESTAMP: vl = 8; break;
    case BSON_T_INT32: vl = 4; break;
    case BSON_T_BOOL: vl = 1; break;
    case BSON_T_NULL: case BSON_T_MINKEY: case BSON_T_MAXKEY: case 0x06: vl = 0; break;
    case BSON_T_OID: vl = 12; break;
    case BSON_T_DECIMAL128: vl = 16; break;
    case BSON_T_UTF8: case 0x0D: case 0x0E:
        if (str_span(p, end, &vl)) return -EBADMSG;
        break;
    case BSON_T_DOC: case BSON_T_ARRAY: {
        if (avail < 5) return -EBADMSG;
        uint32_t l = rd32(p);
        if (l < 5 || l > avail || p[l - 1] != 0) return -EBADMSG;
        vl = l; break;
    }
    case BSON_T_BINARY: {
        if (avail < 5) return -EBADMSG;
        uint32_t l = rd32(p);
        if ((size_t)l > avail - 5) return -EBADMSG;
        vl = 5 + (size_t)l; break;
    }
    case BSON_T_REGEX: {
        const uint8_t *n1 = memchr(p, 0, avail);
        if (!n1) return -EBADMSG;
        const uint8_t *n2 = memchr(n1 + 1, 0, (size_t)(end - (n1 + 1)));
        if (!n2) return -EBADMSG;
        vl = (size_t)(n2 + 1 - p); break;
    }
    default: return -EBADMSG;
    }
    if (vl > avail) return -EBADMSG;
    if (type == BSON_T_BOOL && p[0] > 1) return -EBADMSG;
    it->type = type; it->key = key; it->val = p; it->val_len = vl;
    it->p = p + vl;
    return 1;
}

static int validate_rec(const uint8_t *doc, size_t len, int depth) {
    if (depth > BSON_MAX_DEPTH) return -EBADMSG;
    bson_iter it;
    int rc = bson_iter_init(&it, doc, len);
    if (rc) return rc;
    while ((rc = bson_iter_next(&it)) > 0)
        if (it.type == BSON_T_DOC || it.type == BSON_T_ARRAY) {
            rc = validate_rec(it.val, it.val_len, depth + 1);
            if (rc) return rc;
        }
    return rc < 0 ? -EBADMSG : 0;
}
int bson_validate(const uint8_t *doc, size_t len) { return validate_rec(doc, len, 1); }

#define NEED(t, n) do { if (it->type != (t) || it->val_len < (n)) return -EINVAL; } while (0)
int bson_iter_int32(const bson_iter *it, int32_t *out) { NEED(BSON_T_INT32, 4); *out = (int32_t)rd32(it->val); return 0; }
int bson_iter_int64(const bson_iter *it, int64_t *out) { NEED(BSON_T_INT64, 8); *out = (int64_t)rd64(it->val); return 0; }
int bson_iter_double(const bson_iter *it, double *out) {
    NEED(BSON_T_DOUBLE, 8); uint64_t u = rd64(it->val); memcpy(out, &u, 8); return 0;
}
int bson_iter_bool(const bson_iter *it, int *out) { NEED(BSON_T_BOOL, 1); *out = it->val[0] != 0; return 0; }
int bson_iter_datetime(const bson_iter *it, int64_t *out) { NEED(BSON_T_DATETIME, 8); *out = (int64_t)rd64(it->val); return 0; }
int bson_iter_utf8(const bson_iter *it, str_t *out) {
    if (it->type != BSON_T_UTF8 || it->val_len < 5) return -EINVAL;
    out->p = (const char *)it->val + 4; out->n = it->val_len - 5; return 0;
}
int bson_iter_oid(const bson_iter *it, const uint8_t **oid12) { NEED(BSON_T_OID, 12); *oid12 = it->val; return 0; }
int bson_iter_binary(const bson_iter *it, uint8_t *subtype, const uint8_t **p, size_t *n) {
    NEED(BSON_T_BINARY, 5);
    *subtype = it->val[4]; *p = it->val + 5; *n = it->val_len - 5; return 0;
}
int bson_iter_doc(const bson_iter *it, const uint8_t **doc, size_t *len) {
    if (it->type != BSON_T_DOC && it->type != BSON_T_ARRAY) return -EINVAL;
    *doc = it->val; *len = it->val_len; return 0;
}
int bson_iter_as_double(const bson_iter *it, double *out) {
    int32_t i32; int64_t i64;
    if (!bson_iter_double(it, out)) return 0;
    if (!bson_iter_int32(it, &i32)) { *out = i32; return 0; }
    if (!bson_iter_int64(it, &i64)) { *out = (double)i64; return 0; }
    return -EINVAL;
}
int bson_iter_as_int64(const bson_iter *it, int64_t *out) {
    int32_t i32; double dv;
    if (!bson_iter_int64(it, out)) return 0;
    if (!bson_iter_int32(it, &i32)) { *out = i32; return 0; }
    if (!bson_iter_double(it, &dv)) {
        if (!(dv >= -9007199254740992.0 && dv <= 9007199254740992.0) || dv != (double)(int64_t)dv) return -EINVAL;
        *out = (int64_t)dv; return 0;
    }
    return -EINVAL;
}

int bson_find(const uint8_t *doc, size_t len, const char *dotted, bson_iter *out) {
    if (!dotted || !*dotted) return -EINVAL;
    const char *seg = dotted;
    for (int depth = 0;; depth++) {
        if (depth > BSON_MAX_DEPTH) return -EBADMSG;
        const char *dot = strchr(seg, '.');
        size_t sl = dot ? (size_t)(dot - seg) : strlen(seg);
        bson_iter it;
        int rc = bson_iter_init(&it, doc, len);
        if (rc) return rc;
        int found = 0;
        while ((rc = bson_iter_next(&it)) > 0)
            if (strncmp(it.key, seg, sl) == 0 && it.key[sl] == 0) { found = 1; break; }
        if (rc < 0) return rc;
        if (!found) return 0;
        if (!dot) { *out = it; return 1; }
        if (bson_iter_doc(&it, &doc, &len)) return 0;
        seg = dot + 1;
    }
}

/* ---------- Extended JSON ---------- */
static int j_str(buf_t *o, const uint8_t *s, size_t n) {
    static const char hx[] = "0123456789abcdef";
    int rc = buf_append_byte(o, '"');
    for (size_t i = 0; !rc && i < n;) {
        uint8_t c = s[i];
        if (c < 0x80) {
            if (c == '"' || c == '\\') { uint8_t e[2] = {'\\', c}; rc = buf_append(o, e, 2); }
            else if (c < 0x20) {
                switch (c) {
                case '\n': rc = buf_append_str(o, "\\n"); break;
                case '\r': rc = buf_append_str(o, "\\r"); break;
                case '\t': rc = buf_append_str(o, "\\t"); break;
                default: { uint8_t e[6] = {'\\','u','0','0', (uint8_t)hx[c >> 4], (uint8_t)hx[c & 15]}; rc = buf_append(o, e, 6); }
                }
            } else rc = buf_append_byte(o, c);
            i++; continue;
        }
        /* validate one UTF-8 sequence; else U+FFFD */
        size_t l = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        int ok = l && i + l <= n;
        for (size_t k = 1; ok && k < l; k++) if ((s[i + k] & 0xC0) != 0x80) ok = 0;
        if (ok && l == 3) {
            if (c == 0xE0 && s[i + 1] < 0xA0) ok = 0;
            if (c == 0xED && s[i + 1] > 0x9F) ok = 0;
        }
        if (ok && l == 4) {
            if (c == 0xF0 && s[i + 1] < 0x90) ok = 0;
            if (c == 0xF4 && s[i + 1] > 0x8F) ok = 0;
        }
        if (ok) { rc = buf_append(o, s + i, l); i += l; }
        else { rc = buf_append_str(o, "\xEF\xBF\xBD"); i++; }
    }
    return rc ? rc : buf_append_byte(o, '"');
}
static int j_printf(buf_t *o, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int j_printf(buf_t *o, const char *fmt, ...) {
    char tmp[64];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof tmp) return -EIO;
    return buf_append(o, tmp, (size_t)n);
}
static int j_b64(buf_t *o, const uint8_t *p, size_t n) {
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int rc = 0;
    for (size_t i = 0; !rc && i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        char q[4] = { t[v >> 18], t[(v >> 12) & 63], i + 1 < n ? t[(v >> 6) & 63] : '=', i + 2 < n ? t[v & 63] : '=' };
        rc = buf_append(o, q, 4);
    }
    return rc;
}

static int to_json_rec(buf_t *o, const uint8_t *doc, size_t len, int is_array, int depth) {
    if (depth > BSON_MAX_DEPTH) return -EBADMSG;
    bson_iter it;
    int rc = bson_iter_init(&it, doc, len);
    if (rc) return rc;
    if ((rc = buf_append_byte(o, is_array ? '[' : '{'))) return rc;
    int first = 1;
    while ((rc = bson_iter_next(&it)) > 0) {
        if (!first && (rc = buf_append_byte(o, ','))) return rc;
        first = 0;
        if (!is_array) {
            if ((rc = j_str(o, (const uint8_t *)it.key, strlen(it.key)))) return rc;
            if ((rc = buf_append_byte(o, ':'))) return rc;
        }
        switch (it.type) {
        case BSON_T_DOUBLE: {
            double v; bson_iter_double(&it, &v);
            if (v != v || v - v != 0) rc = buf_append_str(o, "null");
            else rc = j_printf(o, "%.17g", v);
            break;
        }
        case BSON_T_UTF8: case 0x0D: case 0x0E:
            rc = j_str(o, it.val + 4, it.val_len - 5); break;
        case BSON_T_DOC: case BSON_T_ARRAY:
            rc = to_json_rec(o, it.val, it.val_len, it.type == BSON_T_ARRAY, depth + 1); break;
        case BSON_T_BINARY: {
            uint8_t st = 0; const uint8_t *bp = NULL; size_t bn = 0;
            bson_iter_binary(&it, &st, &bp, &bn);
            if ((rc = buf_append_str(o, "{\"$binary\":{\"base64\":\""))) break;
            if ((rc = j_b64(o, bp, bn))) break;
            if ((rc = j_printf(o, "\",\"subType\":\"%02x\"}}", st))) break;
            break;
        }
        case BSON_T_OID: {
            char hex[25]; bson_oid_to_hex(it.val, hex);
            if ((rc = buf_append_str(o, "{\"$oid\":\""))) break;
            if ((rc = buf_append(o, hex, 24))) break;
            rc = buf_append_str(o, "\"}"); break;
        }
        case BSON_T_BOOL: rc = buf_append_str(o, it.val[0] ? "true" : "false"); break;
        case BSON_T_DATETIME: {
            int64_t v = 0; bson_iter_datetime(&it, &v);
            rc = j_printf(o, "{\"$date\":%lld}", (long long)v); break;
        }
        case BSON_T_INT32: { int32_t v = 0; bson_iter_int32(&it, &v); rc = j_printf(o, "%d", v); break; }
        case BSON_T_INT64: { int64_t v = 0; bson_iter_int64(&it, &v); rc = j_printf(o, "%lld", (long long)v); break; }
        default: rc = buf_append_str(o, "null"); break; /* null, regex, timestamp, etc. */
        }
        if (rc) return rc;
    }
    if (rc < 0) return rc;
    return buf_append_byte(o, is_array ? ']' : '}');
}
int bson_to_json(buf_t *out, const uint8_t *doc, size_t len) { return to_json_rec(out, doc, len, 0, 1); }
