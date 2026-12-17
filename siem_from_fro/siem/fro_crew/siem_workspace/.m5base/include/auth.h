/* auth.h — static admin key → stateless HMAC-SHA256 session cookie (D7). OWNER: crew-3. */
#ifndef SIEM_AUTH_H
#define SIEM_AUTH_H
#include "common.h"
#include "http.h"

#define AUTH_COOKIE_NAME "siem_session"
#define AUTH_SESSION_SECS 43200   /* 12 h; also the cookie Max-Age */

/* admin_key must be >= 32 chars, else -EINVAL. Derives the MAC key = HMAC(admin_key,"siem-session-v1")
 * (the raw admin key is never used as a MAC key). Call once before workers start. */
int  auth_init(const char *admin_key);
/* Required for Origin checking (not in the PLAN.md signature, added by crew-3): base_url from config,
 * e.g. "https://gaia:8443"; a trailing '/' is ignored. Until set, any non-empty Origin is denied. */
int  auth_set_base_url(const char *base_url);

/* Constant-time key check. Success: appends "siem_session=<exp>.<b64url(HMAC(k,exp))>; HttpOnly; Secure;
 * SameSite=Strict; Path=/; Max-Age=43200" to *set_cookie_value, returns 0. Wrong key: -EACCES
 * immediately (no sleep; see auth_throttle_*). Not initialised/bad args: -EINVAL. -ENOMEM on buffer failure. */
int  auth_login(str_t presented_key, buf_t *set_cookie_value);
/* Appends a cookie-clearing Set-Cookie value (Max-Age=0). */
int  auth_logout_cookie(buf_t *set_cookie_value);
/* AUTH_BAD_ORIGIN (router → 403 forbidden_origin) if Origin is present and neither == base_url nor
 * == "https://" + Host (D21; checked first). Else 1 ok / 0 deny (→ 401): valid unexpired cookie AND
 * (GET/HEAD OR X-SIEM-CSRF == "1"). */
#define AUTH_BAD_ORIGIN (-1)
int  auth_check(const http_req *req);

/* Same with an explicit clock (unix seconds) — for tests. */
int  auth_login_at(str_t presented_key, buf_t *set_cookie_value, int64_t now, int sleep_on_fail /* ignored */);
int  auth_check_at(const http_req *req, int64_t now);

/* Process-wide per-IP login throttle (D11). check: 1 allowed, 0 throttled (*retry_after_s = seconds, >=1).
 * record: failure counts, success resets. ip = textual address, truncated to 45 chars. Thread-safe. */
int  auth_throttle_check(const char *ip, int64_t now_ms, int *retry_after_s);
void auth_throttle_record(const char *ip, int64_t now_ms, int success);
#endif
