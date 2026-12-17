/* scram.h — SCRAM-SHA-256 client (RFC 5802 / 7677). OWNER: crew-2.
 * Crypto primitives (PBKDF2, HMAC, SHA-256) come from libcrypto; the protocol is ours.
 * SASLprep: only ASCII printable passwords (0x20..0x7E) are supported; anything else
 * returns -EINVAL (SASLprep is the identity on such strings). Usernames may contain any
 * non-control ASCII; '=' and ',' are escaped per RFC. Server signature is always verified. */
#ifndef SIEM_SCRAM_H
#define SIEM_SCRAM_H

#include "common.h"

#define SCRAM_MIN_ITER 4096u      /* below this we refuse (downgrade defence) */
#define SCRAM_MAX_ITER 1000000u   /* above this we refuse (CPU DoS defence) */

typedef struct scram_ctx {
    buf_t first_bare;             /* "n=<user>,r=<cnonce>" */
    char cnonce[64];
    uint8_t server_sig[32];
    int state;                    /* 0 new, 1 sent first, 2 sent final */
} scram_ctx;

/* Builds the GS2 client-first message "n,,n=<user>,r=<nonce>" into out (appended).
 * fixed_nonce: NULL for 24 random bytes from getrandom (production); tests only otherwise. */
int  scram_start(scram_ctx *c, const char *user, const char *fixed_nonce, buf_t *client_first);
/* Consumes server-first, appends client-final ("c=biws,r=..,p=..") to out. */
int  scram_step(scram_ctx *c, const char *pass, const uint8_t *server_first, size_t n, buf_t *client_final);
/* Verifies server-final ("v=<sig>"): 0 ok, -EACCES on server error/mismatch, -EPROTO malformed. */
int  scram_finish(scram_ctx *c, const uint8_t *server_final, size_t n);
void scram_clear(scram_ctx *c);   /* frees + secure_zero */

#endif
