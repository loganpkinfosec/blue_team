/* token.h — webhook token generation/validation. OWNER: crew-3. */
#ifndef SIEM_TOKEN_H
#define SIEM_TOKEN_H
#include "common.h"

#define TOKEN_RAW_BYTES 32   /* 256 bits (D5) */
#define TOKEN_STR_LEN   43   /* base64url, no padding */
#define TOKEN_MIN_DISTINCT 16   /* custom tokens only (D71); a random token has ~31 */

/* Writes TOKEN_STR_LEN chars + NUL (needs out_sz >= TOKEN_STR_LEN+1). Randomness comes only from
 * getrandom(2) (retries EINTR/short reads); on any failure returns negative errno and out is
 * zeroed: it never falls back to a weak source. */
int token_generate(char *out, size_t out_sz);

/* 1 if exactly TOKEN_STR_LEN chars, all in [A-Za-z0-9_-]; else 0. Does not read s.p if length wrong. */
int token_validate(str_t s);

/* M16 D71: a token the user supplies. 1 = ok; else 0 and *why (nullable) = "format" (not token_validate()),
 * "encoding" (not the canonical base64url of 32 bytes: the low 4 bits of the last char must be 0) or "weak" (fewer
 * than TOKEN_MIN_DISTINCT different chars). The strings are constants; the token is never echoed. */
int token_validate_custom(str_t s, const char **why);

/* M16 D71: 1 and *tok (points into in) for a bare token, https://<authority>/hook/<token> or wss://<authority>/hook/<token>
 * (lowercase scheme, non-empty authority, nothing after the token); else 0. Does NOT validate the token itself. */
int token_from_uri(str_t in, str_t *tok);

/* base64url (no padding) of in[0..n) into out (needs 4*ceil(n/3) bytes, no NUL written). Returns chars written. */
size_t b64url_encode(const uint8_t *in, size_t n, char *out);
#endif
