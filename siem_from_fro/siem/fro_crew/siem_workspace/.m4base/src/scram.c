/* scram.c — SCRAM-SHA-256 client. OWNER: crew-2. See scram.h. */
#include "scram.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <sys/random.h>
#include <stdio.h>

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_enc(buf_t *o, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        char q[4] = { B64[v >> 18], B64[(v >> 12) & 63], i + 1 < n ? B64[(v >> 6) & 63] : '=', i + 2 < n ? B64[v & 63] : '=' };
        int rc = buf_append(o, q, 4);
        if (rc) return rc;
    }
    return 0;
}
/* strict standard base64 with padding; returns decoded length or -EPROTO; out must hold n*3/4 */
static ssize_t b64_dec(const char *s, size_t n, uint8_t *out, size_t cap) {
    if (n == 0 || n % 4) return -EPROTO;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        uint32_t v = 0; int pad = 0;
        for (int k = 0; k < 4; k++) {
            char c = s[i + k]; const char *q;
            if (c == '=' && i + 4 == n && k >= 2) { pad++; v <<= 6; continue; }
            if (pad || c == 0 || !(q = memchr(B64, c, 64))) return -EPROTO;
            v = v << 6 | (uint32_t)(q - B64);
        }
        if ((pad == 1 && (v & 0xFF)) || (pad == 2 && (v & 0xFFFF))) return -EPROTO; /* non-canonical */
        size_t take = 3 - (size_t)pad;
        if (o + take > cap) return -EPROTO;
        out[o++] = (uint8_t)(v >> 16);
        if (take > 1) out[o++] = (uint8_t)(v >> 8);
        if (take > 2) out[o++] = (uint8_t)v;
    }
    return (ssize_t)o;
}

static int hmac256(const uint8_t *key, size_t kl, const void *d, size_t dl, uint8_t out[32]) {
    unsigned int ol = 0;
    if (!HMAC(EVP_sha256(), key, (int)kl, d, dl, out, &ol) || ol != 32) return -EIO;
    return 0;
}

void scram_clear(scram_ctx *c) {
    buf_free(&c->first_bare);
    secure_zero(c, sizeof *c);
}

int scram_start(scram_ctx *c, const char *user, const char *fixed_nonce, buf_t *out) {
    memset(c, 0, sizeof *c);
    if (!user || !*user || !out) return -EINVAL;
    if (fixed_nonce) {
        if (strlen(fixed_nonce) >= sizeof c->cnonce) return -EINVAL;
        for (const char *q = fixed_nonce; *q; q++) if (*q < 0x21 || *q > 0x7E || *q == ',') return -EINVAL;
        strcpy(c->cnonce, fixed_nonce);
    } else {
        uint8_t r[24]; size_t got = 0;
        while (got < sizeof r) {
            ssize_t n = getrandom(r + got, sizeof r - got, 0);
            if (n < 0) { if (errno == EINTR) continue; return -errno; }
            got += (size_t)n;
        }
        buf_t t = {0};
        int rc = b64_enc(&t, r, sizeof r);      /* 32 chars, no ',' in alphabet */
        if (rc || t.len >= sizeof c->cnonce) { buf_free(&t); return rc ? rc : -EIO; }
        memcpy(c->cnonce, t.p, t.len); c->cnonce[t.len] = 0;
        buf_free(&t); secure_zero(r, sizeof r);
    }
    int rc = buf_append_str(&c->first_bare, "n=");
    for (const unsigned char *q = (const unsigned char *)user; !rc && *q; q++) {
        if (*q < 0x20 || *q >= 0x7F) { rc = -EINVAL; break; }
        if (*q == '=') rc = buf_append_str(&c->first_bare, "=3D");
        else if (*q == ',') rc = buf_append_str(&c->first_bare, "=2C");
        else rc = buf_append_byte(&c->first_bare, *q);
    }
    if (!rc) rc = buf_append_str(&c->first_bare, ",r=");
    if (!rc) rc = buf_append_str(&c->first_bare, c->cnonce);
    if (!rc) rc = buf_append_str(out, "n,,");
    if (!rc) rc = buf_append(out, c->first_bare.p, c->first_bare.len);
    if (rc) { buf_free(&c->first_bare); return rc; }
    c->state = 1;
    return 0;
}

int scram_step(scram_ctx *c, const char *pass, const uint8_t *sf, size_t sfl, buf_t *out) {
    if (c->state != 1 || !pass || !sf || !out) return -EINVAL;
    size_t pl = strlen(pass);
    if (pl == 0 || pl > 1024) return -EINVAL;
    for (size_t i = 0; i < pl; i++) if ((unsigned char)pass[i] < 0x20 || (unsigned char)pass[i] > 0x7E) return -EINVAL;
    if (sfl < 8 || sfl > 2048) return -EPROTO;

    /* parse "r=<nonce>,s=<b64 salt>,i=<iter>" strictly; reject mandatory extension "m=" */
    const char *s = (const char *)sf, *e = s + sfl;
    if (s[0] != 'r' || s[1] != '=') return -EPROTO;
    const char *rn = s + 2, *c1 = memchr(rn, ',', (size_t)(e - rn));
    if (!c1) return -EPROTO;
    size_t rnl = (size_t)(c1 - rn), cl = strlen(c->cnonce);
    if (rnl <= cl || memcmp(rn, c->cnonce, cl) != 0) return -EPROTO;   /* must extend our nonce */
    for (size_t i = 0; i < rnl; i++) if ((unsigned char)rn[i] < 0x21 || (unsigned char)rn[i] > 0x7E) return -EPROTO;
    const char *sp = c1 + 1;
    if ((size_t)(e - sp) < 4 || sp[0] != 's' || sp[1] != '=') return -EPROTO;
    sp += 2;
    const char *c2 = memchr(sp, ',', (size_t)(e - sp));
    if (!c2) return -EPROTO;
    uint8_t salt[1024];
    ssize_t sl = b64_dec(sp, (size_t)(c2 - sp), salt, sizeof salt);
    if (sl < 1) return -EPROTO;
    const char *ip = c2 + 1;
    if ((size_t)(e - ip) < 3 || ip[0] != 'i' || ip[1] != '=') return -EPROTO;
    ip += 2;
    uint64_t iter = 0; size_t nd = 0;
    for (; ip + nd < e && nd < 10; nd++) {
        if (ip[nd] < '0' || ip[nd] > '9') break;
        iter = iter * 10 + (uint64_t)(ip[nd] - '0');
    }
    if (nd == 0 || ip + nd != e) return -EPROTO;       /* trailing junk / extensions */
    if (iter < SCRAM_MIN_ITER || iter > SCRAM_MAX_ITER) return -EPROTO;

    uint8_t salted[32], ckey[32], skey[32], stored[32], csig[32], ssigkey[32], proof[32];
    int rc = -EIO;
    if (PKCS5_PBKDF2_HMAC(pass, (int)pl, salt, (int)sl, (int)iter, EVP_sha256(), 32, salted) != 1) goto out;
    if (hmac256(salted, 32, "Client Key", 10, ckey)) goto out;
    if (hmac256(salted, 32, "Server Key", 10, skey)) goto out;
    if (!SHA256(ckey, 32, stored)) goto out;

    /* client-final-without-proof */
    buf_t fin = {0}, am = {0};
    rc = buf_append_str(&fin, "c=biws,r=");
    if (!rc) rc = buf_append(&fin, rn, rnl);
    /* AuthMessage = first_bare "," server_first "," final_without_proof */
    if (!rc) rc = buf_append(&am, c->first_bare.p, c->first_bare.len);
    if (!rc) rc = buf_append_byte(&am, ',');
    if (!rc) rc = buf_append(&am, sf, sfl);
    if (!rc) rc = buf_append_byte(&am, ',');
    if (!rc) rc = buf_append(&am, fin.p, fin.len);
    if (rc) { buf_free(&fin); buf_free(&am); goto out; }
    if ((rc = hmac256(stored, 32, am.p, am.len, csig))) { buf_free(&fin); buf_free(&am); goto out; }
    if ((rc = hmac256(skey, 32, am.p, am.len, ssigkey))) { buf_free(&fin); buf_free(&am); goto out; }
    memcpy(c->server_sig, ssigkey, 32);
    for (int i = 0; i < 32; i++) proof[i] = ckey[i] ^ csig[i];
    rc = buf_append_str(&fin, ",p=");
    if (!rc) rc = b64_enc(&fin, proof, 32);
    if (!rc) rc = buf_append(out, fin.p, fin.len);
    buf_free(&fin); buf_free(&am);
    if (!rc) c->state = 2;
out:
    secure_zero(salted, 32); secure_zero(ckey, 32); secure_zero(skey, 32); secure_zero(stored, 32);
    secure_zero(csig, 32); secure_zero(ssigkey, 32); secure_zero(proof, 32); secure_zero(salt, sizeof salt);
    return rc;
}

int scram_finish(scram_ctx *c, const uint8_t *sf, size_t n) {
    if (c->state != 2 || !sf) return -EINVAL;
    if (n >= 2 && sf[0] == 'e' && sf[1] == '=') return -EACCES;
    if (n < 3 || n > 256 || sf[0] != 'v' || sf[1] != '=') return -EPROTO;
    uint8_t sig[64];
    ssize_t sl = b64_dec((const char *)sf + 2, n - 2, sig, sizeof sig);
    if (sl != 32) return -EPROTO;
    int ok = CRYPTO_memcmp(sig, c->server_sig, 32) == 0;
    secure_zero(sig, sizeof sig);
    return ok ? 0 : -EACCES;
}
