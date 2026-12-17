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
