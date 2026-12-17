/* auth.c — OWNER: crew-3. HMAC-SHA256 via libcrypto; all secret compares via CRYPTO_memcmp. */
#include <strings.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "auth.h"
#include "token.h"   /* b64url_encode */

#define SIG_B64_LEN 43          /* 32-byte MAC → 43 base64url chars */
#define EXP_MAX_DIGITS 12

static struct {
    int ready;
    uint8_t mackey[32];         /* HMAC(admin_key, "siem-session-v1") */
    uint8_t keymac[32];         /* HMAC(mackey, admin_key): fixed-length value to compare logins against */
    char base[256]; size_t base_len;
} A;

static int hmac256(const uint8_t *key, size_t klen, const void *msg, size_t mlen, uint8_t out[32]) {
    unsigned int ol = 0;
    if (klen > INT32_MAX) return -EINVAL;
    if (!HMAC(EVP_sha256(), key, (int)klen, (const unsigned char *)msg, mlen, out, &ol) || ol != 32)
        return -EIO;
    return 0;
}

int auth_init(const char *admin_key) {
    if (!admin_key) return -EINVAL;
    size_t n = strlen(admin_key);
    if (n < 32) return -EINVAL;
    uint8_t mk[32], km[32];
    int rc = hmac256((const uint8_t *)admin_key, n, "siem-session-v1", 15, mk);
    if (rc) return rc;
    rc = hmac256(mk, sizeof mk, admin_key, n, km);
    if (rc) { secure_zero(mk, sizeof mk); return rc; }
    memcpy(A.mackey, mk, 32); memcpy(A.keymac, km, 32);
    secure_zero(mk, sizeof mk); secure_zero(km, sizeof km);
    A.ready = 1;
    return 0;
}

int auth_set_base_url(const char *base_url) {
    if (!base_url) return -EINVAL;
    size_t n = strlen(base_url);
    while (n && base_url[n - 1] == '/') n--;
    if (n == 0 || n >= sizeof A.base) return -EINVAL;
    memcpy(A.base, base_url, n); A.base[n] = 0; A.base_len = n;
    return 0;
}

static int make_sig(const char *exp, size_t explen, char out[SIG_B64_LEN]) {
    uint8_t mac[32];
    int rc = hmac256(A.mackey, sizeof A.mackey, exp, explen, mac);
    if (rc) return rc;
    size_t n = b64url_encode(mac, sizeof mac, out);
    return n == SIG_B64_LEN ? 0 : -EIO;
}

static int emit_cookie(int64_t now, buf_t *out) {
    char exp[24];
    int64_t e = now + AUTH_SESSION_SECS;
    if (e <= 0) return -EINVAL;
    size_t el = 0; char tmp[24];
    while (e) { tmp[el++] = (char)('0' + e % 10); e /= 10; }
    for (size_t i = 0; i < el; i++) exp[i] = tmp[el - 1 - i];
    char sig[SIG_B64_LEN];
    int rc = make_sig(exp, el, sig);
    if (rc) return rc;
    if ((rc = buf_append_str(out, AUTH_COOKIE_NAME "="))) return rc;
    if ((rc = buf_append(out, exp, el))) return rc;
    if ((rc = buf_append_byte(out, '.'))) return rc;
    if ((rc = buf_append(out, sig, SIG_B64_LEN))) return rc;
    return buf_append_str(out, "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200");
}

int auth_login_at(str_t key, buf_t *out, int64_t now, int sleep_on_fail) {
    if (!A.ready || !out || (!key.p && key.n)) return -EINVAL;
    uint8_t want[32];
    /* MAC the presented key to a fixed length so neither content nor length leaks via timing. */
    int rc = hmac256(A.mackey, sizeof A.mackey, key.p ? key.p : "", key.n, want);
    if (rc) return rc;
    int bad = CRYPTO_memcmp(want, A.keymac, 32) != 0;
    secure_zero(want, sizeof want);
    (void)sleep_on_fail;   /* never sleeps (D11): brute force is limited by auth_throttle_* */
    if (bad) return -EACCES;
    return emit_cookie(now, out);
}

int auth_login(str_t key, buf_t *out) { return auth_login_at(key, out, (int64_t)time(NULL), 0); }

int auth_logout_cookie(buf_t *out) {
    if (!out) return -EINVAL;
    return buf_append_str(out, AUTH_COOKIE_NAME "=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
}

/* Find the first cookie named siem_session in a raw Cookie header ("a=b; c=d"). */
static int find_cookie(str_t h, str_t *val) {
    static const char name[] = AUTH_COOKIE_NAME;
    const size_t nl = sizeof name - 1;
    size_t i = 0;
    while (i < h.n) {
        while (i < h.n && (h.p[i] == ' ' || h.p[i] == ';' || h.p[i] == '\t')) i++;
        size_t s = i;
        while (i < h.n && h.p[i] != ';') i++;
        size_t e = i;                                    /* pair = h.p[s..e) */
        if (e - s > nl && memcmp(h.p + s, name, nl) == 0 && h.p[s + nl] == '=') {
            val->p = h.p + s + nl + 1; val->n = e - s - nl - 1;
            while (val->n && (val->p[val->n - 1] == ' ' || val->p[val->n - 1] == '\t')) val->n--;
            return 1;
        }
    }
    return 0;
}

static int cookie_valid(str_t c, int64_t now) {
    /* <exp digits>.<43 b64url> */
    if (c.n < 1 + 1 + SIG_B64_LEN || c.n > EXP_MAX_DIGITS + 1 + SIG_B64_LEN) return 0;
    size_t el = c.n - SIG_B64_LEN - 1;
    if (c.p[el] != '.') return 0;
    int64_t exp = 0;
    for (size_t i = 0; i < el; i++) {
        if (c.p[i] < '0' || c.p[i] > '9') return 0;
        exp = exp * 10 + (c.p[i] - '0');
    }
    char sig[SIG_B64_LEN];
    if (make_sig(c.p, el, sig) != 0) return 0;
    if (CRYPTO_memcmp(sig, c.p + el + 1, SIG_B64_LEN) != 0) return 0;
    return exp > now;                                    /* checked after the MAC: expiry is authenticated */
}

/* D21 same-origin: Origin == base_url, or == "https://" + Host (host case-insensitive, port as sent). */
static int origin_ok(const http_req *req) {
    str_t o = req->origin, h = req->host;
    if (A.base_len && o.n == A.base_len && memcmp(o.p, A.base, A.base_len) == 0) return 1;
    if (h.n == 0 || h.n > 255 || o.n != 8 + h.n || memcmp(o.p, "https://", 8) != 0) return 0;
    for (size_t i = 0; i < h.n; i++) {
        unsigned char ch = (unsigned char)h.p[i];
        if (ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == '@') return 0;
    }
    return strncasecmp(o.p + 8, h.p, h.n) == 0;   /* h has no NUL, so a NUL in o just mismatches */
}

int auth_check_at(const http_req *req, int64_t now) {
    if (!A.ready || !req) return 0;
    if (req->origin.n && !origin_ok(req)) return AUTH_BAD_ORIGIN;
    str_t c;
    if (!find_cookie(req->cookie, &c)) return 0;
    if (!cookie_valid(c, now)) return 0;
    if (req->method != HTTP_GET && req->method != HTTP_HEAD) {
        if (req->csrf.n != 1 || req->csrf.p[0] != '1') return 0;
    }
    return 1;
}

int auth_check(const http_req *req) { return auth_check_at(req, (int64_t)time(NULL)); }

/* ---- per-IP login throttle (D11) ------------------------------------------------------------
 * Fixed 4096-slot open-addressed table, 8-slot probe window; when the window is full the
 * least-recently-seen slot in it is evicted. One mutex, O(1), no allocation, no sleeping.
 * Policy: 5 free failures; failure n>5 locks the IP for 2^(n-6) s (1,2,4,...), capped at 900 s.
 * An IP idle for an hour is forgotten. */
#include <pthread.h>
#define TH_SLOTS 4096
#define TH_PROBE 8
#define TH_IPMAX 45
#define TH_FREE_FAILS 5
#define TH_CAP_S 900
#define TH_FORGET_MS (3600 * 1000LL)

typedef struct { char ip[TH_IPMAX + 1]; int used; uint32_t fails; int64_t last_ms, until_ms; } th_slot;
static th_slot th_tab[TH_SLOTS];
static pthread_mutex_t th_mu = PTHREAD_MUTEX_INITIALIZER;

static inline size_t th_key(const char *ip, char out[TH_IPMAX + 1], uint32_t *h) {
    size_t n = 0; uint32_t x = 2166136261u;
    if (ip) while (n < TH_IPMAX && ip[n]) { out[n] = ip[n]; x = (x ^ (uint8_t)ip[n]) * 16777619u; n++; }
    out[n] = 0; *h = x; return n;
}
static inline int th_eq(const th_slot *s, const char *k, size_t n) {
    return s->used && memcmp(s->ip, k, n + 1) == 0;
}

int auth_throttle_check(const char *ip, int64_t now_ms, int *retry_after_s) {
    char k[TH_IPMAX + 1]; uint32_t h; size_t n = th_key(ip, k, &h);
    int allowed = 1; int64_t left = 0;
    if (pthread_mutex_lock(&th_mu) != 0) return 0;      /* fail closed */
    for (int i = 0; i < TH_PROBE; i++) {
        th_slot *s = &th_tab[(h + (uint32_t)i) % TH_SLOTS];
        if (!th_eq(s, k, n)) continue;
        if (s->until_ms > now_ms) { allowed = 0; left = s->until_ms - now_ms; }
        break;
    }
    pthread_mutex_unlock(&th_mu);
    if (retry_after_s) *retry_after_s = allowed ? 0 : (int)((left + 999) / 1000);
    return allowed;
}

void auth_throttle_record(const char *ip, int64_t now_ms, int success) {
    char k[TH_IPMAX + 1]; uint32_t h; size_t n = th_key(ip, k, &h);
    if (pthread_mutex_lock(&th_mu) != 0) return;
    th_slot *hit = NULL, *free_ = NULL, *lru = NULL;
    for (int i = 0; i < TH_PROBE; i++) {
        th_slot *s = &th_tab[(h + (uint32_t)i) % TH_SLOTS];
        if (th_eq(s, k, n)) { hit = s; break; }
        if (!s->used) { if (!free_) free_ = s; }
        else if (!lru || s->last_ms < lru->last_ms) lru = s;
    }
    if (success) { if (hit) memset(hit, 0, sizeof *hit); }
    else {
        if (!hit) {
            hit = free_ ? free_ : lru;
            memset(hit, 0, sizeof *hit);
            memcpy(hit->ip, k, n + 1); hit->used = 1;
        } else if (now_ms - hit->last_ms > TH_FORGET_MS) { hit->fails = 0; hit->until_ms = 0; }
        hit->last_ms = now_ms;
        if (hit->fails < 1000) hit->fails++;
        if (hit->fails > TH_FREE_FAILS) {
            uint32_t e = hit->fails - TH_FREE_FAILS - 1;
            int64_t secs = e >= 10 ? TH_CAP_S : (1LL << e);
            if (secs > TH_CAP_S) secs = TH_CAP_S;
            hit->until_ms = now_ms + secs * 1000;
        }
    }
    pthread_mutex_unlock(&th_mu);
}
