/* token.c — OWNER: crew-3. */
#include <sys/random.h>
#include "token.h"

static const char B64URL[64] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t b64url_encode(const uint8_t *in, size_t n, char *out) {
    char *o = out;
    size_t i = 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        *o++ = B64URL[v >> 18]; *o++ = B64URL[(v >> 12) & 63];
        *o++ = B64URL[(v >> 6) & 63]; *o++ = B64URL[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        *o++ = B64URL[v >> 18]; *o++ = B64URL[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        *o++ = B64URL[v >> 18]; *o++ = B64URL[(v >> 12) & 63]; *o++ = B64URL[(v >> 6) & 63];
    }
    return (size_t)(o - out);
}

int token_generate(char *out, size_t out_sz) {
    if (!out || out_sz < TOKEN_STR_LEN + 1) return -EINVAL;
    uint8_t raw[TOKEN_RAW_BYTES];
    size_t got = 0;
    while (got < sizeof raw) {
        ssize_t r = getrandom(raw + got, sizeof raw - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno ? errno : EIO;
            secure_zero(raw, sizeof raw); out[0] = 0;
            return -e;
        }
        if (r == 0) { secure_zero(raw, sizeof raw); out[0] = 0; return -EIO; }
        got += (size_t)r;
    }
    size_t n = b64url_encode(raw, sizeof raw, out);
    secure_zero(raw, sizeof raw);
    if (n != TOKEN_STR_LEN) { out[0] = 0; return -EIO; }   /* broken invariant: fail closed */
    out[n] = 0;
    return 0;
}

static inline int tok_ok(unsigned char c) {
    return (c >= 'A' && c <= 'Z') | (c >= 'a' && c <= 'z') | (c >= '0' && c <= '9') | (c == '-') | (c == '_');
}

int token_validate(str_t s) {
    if (s.n != TOKEN_STR_LEN || !s.p) return 0;
    int ok = 1;                                   /* no early exit: branch-free over the 43 bytes */
    for (size_t i = 0; i < TOKEN_STR_LEN; i++) ok &= tok_ok((unsigned char)s.p[i]);
    return ok;
}

int token_validate_custom(str_t s, const char **why) {
    static const char LAST[16] = "AEIMQUYcgkosw048";   /* base64url values with the low 2 bits clear (258 bits carry 256) */
    const char *w = NULL;
    if (!token_validate(s)) w = "format";
    else {
        unsigned char l = (unsigned char)s.p[TOKEN_STR_LEN - 1];
        int canon = 0;
        for (size_t i = 0; i < sizeof LAST; i++) canon |= l == (unsigned char)LAST[i];
        uint64_t set[2] = { 0, 0 };                    /* the alphabet is ASCII (checked above) */
        for (size_t i = 0; i < TOKEN_STR_LEN; i++) {
            unsigned char c = (unsigned char)s.p[i];
            uint64_t bit = 1ull << (c & 63), hi = -(uint64_t)(c >> 6 & 1);
            set[0] |= bit & ~hi;
            set[1] |= bit & hi;
        }
        int distinct = __builtin_popcountll(set[0]) + __builtin_popcountll(set[1]);
        if (!canon) w = "encoding";
        else if (distinct < TOKEN_MIN_DISTINCT) w = "weak";
    }
    if (w && why) *why = w;
    return w == NULL;
}

/* 1 if s holds a char that would end a path segment. */
static int has_delim(str_t s) {
    for (size_t i = 0; i < s.n; i++)
        if (s.p[i] == '/' || s.p[i] == '?' || s.p[i] == '#') return 1;
    return 0;
}

int token_from_uri(str_t in, str_t *tok) {
    static const char HOOK[] = "/hook/";
    if (!tok) return 0;
    *tok = (str_t){ NULL, 0 };
    if (!in.p || !in.n) return 0;
    size_t skip = in.n >= 8 && !memcmp(in.p, "https://", 8) ? 8 : in.n >= 6 && !memcmp(in.p, "wss://", 6) ? 6 : 0;
    str_t t = { in.p + skip, in.n - skip };
    if (skip) {
        const char *sl = t.n ? memchr(t.p, '/', t.n) : NULL;
        if (!sl || sl == t.p) return 0;                /* no path, or an empty authority */
        for (const char *a = t.p; a < sl; a++)
            if ((unsigned char)*a <= 0x20 || (unsigned char)*a >= 0x7f || *a == '?' || *a == '#') return 0;
        t.n -= (size_t)(sl - t.p);
        t.p = sl;
        if (t.n < sizeof HOOK - 1 || memcmp(t.p, HOOK, sizeof HOOK - 1)) return 0;
        t.p += sizeof HOOK - 1;
        t.n -= sizeof HOOK - 1;
    }
    if (!t.n || has_delim(t)) return 0;
    *tok = t;
    return 1;
}
