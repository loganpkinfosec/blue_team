/* token.h — webhook token generation/validation. OWNER: crew-3. */
#ifndef SIEM_TOKEN_H
#define SIEM_TOKEN_H
#include "common.h"

#define TOKEN_RAW_BYTES 32   /* 256 bits (D5) */
#define TOKEN_STR_LEN   43   /* base64url, no padding */

/* Writes TOKEN_STR_LEN chars + NUL (needs out_sz >= TOKEN_STR_LEN+1). Randomness comes only from
 * getrandom(2) (retries EINTR/short reads); on any failure returns negative errno and out is
 * zeroed: it never falls back to a weak source. */
int token_generate(char *out, size_t out_sz);

/* 1 if exactly TOKEN_STR_LEN chars, all in [A-Za-z0-9_-]; else 0. Does not read s.p if length wrong. */
int token_validate(str_t s);

/* base64url (no padding) of in[0..n) into out (needs 4*ceil(n/3) bytes, no NUL written). Returns chars written. */
size_t b64url_encode(const uint8_t *in, size_t n, char *out);
#endif
