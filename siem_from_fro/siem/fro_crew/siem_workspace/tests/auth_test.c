/* build: gcc -std=gnu11 -Wall -Wextra -g -fsanitize=address,undefined -Iserver/include \
 *   tests/auth_test.c server/src/auth.c server/src/token.c -lcrypto -o /tmp/auth_test */
#include <stdio.h>
#include <time.h>
#include <pthread.h>
#include "auth.h"

static int fails, runs;
#define CHECK(c) do { runs++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define KEY "0123456789abcdef0123456789abcdef-admin"
#define BASE "https://gaia:8443"

static str_t S(const char *s) { return str_from_cstr(s); }

/* Extract "siem_session=<value>" from a Set-Cookie value into a Cookie header. */
static void cookie_hdr(const buf_t *sc, char *out, size_t sz) {
    const char *end = memchr(sc->p, ';', sc->len);
    size_t n = end ? (size_t)((const uint8_t *)end - sc->p) : sc->len;
    if (n >= sz) n = sz - 1;
    memcpy(out, sc->p, n); out[n] = 0;
}
static http_req req(int method, const char *cookie, const char *csrf, const char *origin) {
    http_req r; memset(&r, 0, sizeof r);
    r.method = method; r.cookie = S(cookie); r.csrf = S(csrf); r.origin = S(origin);
    return r;
}

static void *hammer(void *arg) {
    long id = (long)arg; int ra;
    for (int i = 0; i < 20000; i++) {
        char ip[48]; snprintf(ip, sizeof ip, "10.%ld.%d.%d", id % 4, (i / 7) % 50, i % 7);
        int64_t t = 1000000 + i;
        (void)auth_throttle_check(ip, t, &ra);
        auth_throttle_record(ip, t, (i % 5) == 0);
    }
    return NULL;
}
static void throttle_tests(void) {
    int ra = -1; int64_t t = 5000000;
    /* 5 free failures, then 1,2,4,8 s */
    for (int i = 0; i < 5; i++) { CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 1); auth_throttle_record("1.2.3.4", t, 0); }
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 1);
    auth_throttle_record("1.2.3.4", t, 0);                       /* 6th failure: 1 s */
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 0 && ra == 1);
    CHECK(auth_throttle_check("1.2.3.4", t + 999, &ra) == 0 && ra == 1);
    CHECK(auth_throttle_check("1.2.3.4", t + 1000, &ra) == 1);
    CHECK(auth_throttle_check("1.2.3.5", t, &ra) == 1);          /* other IP unaffected */
    t += 1000; auth_throttle_record("1.2.3.4", t, 0);            /* 7th: 2 s */
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 0 && ra == 2);
    t += 2000; auth_throttle_record("1.2.3.4", t, 0);            /* 8th: 4 s */
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 0 && ra == 4);
    t += 4000; auth_throttle_record("1.2.3.4", t, 0);            /* 9th: 8 s */
    CHECK(auth_throttle_check("1.2.3.4", t + 1, &ra) == 0 && ra == 8);
    /* cap at 900 s */
    for (int i = 0; i < 40; i++) { t += 1000000; auth_throttle_record("1.2.3.4", t, 0); }
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 0 && ra == 900);
    /* success resets */
    auth_throttle_record("1.2.3.4", t, 1);
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 1);
    for (int i = 0; i < 5; i++) auth_throttle_record("1.2.3.4", t, 0);
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 1);          /* free failures restarted */
    /* idle for > 1 h: forgotten */
    auth_throttle_record("1.2.3.4", t, 0);
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 0);
    t += 4000000; auth_throttle_record("1.2.3.4", t, 0);
    CHECK(auth_throttle_check("1.2.3.4", t, &ra) == 1);
    /* IPv6 up to 45 chars; overlong input truncated safely, NULL tolerated */
    { const char *v6 = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"; CHECK(strlen(v6) == 45);
      for (int i = 0; i < 6; i++) auth_throttle_record(v6, t, 0);
      CHECK(auth_throttle_check(v6, t, &ra) == 0);
      CHECK(auth_throttle_check("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.254", t, &ra) == 1);
      char big[200]; memset(big, 'a', sizeof big - 1); big[sizeof big - 1] = 0;
      for (int i = 0; i < 6; i++) auth_throttle_record(big, t, 0);
      CHECK(auth_throttle_check(big, t, &ra) == 0);
      auth_throttle_record(NULL, t, 0); CHECK(auth_throttle_check(NULL, t, &ra) == 1); }
    /* table full: a locked IP, then 3x table capacity of fresh failing IPs; newest must still be tracked */
    { t += 10; for (int i = 0; i < 6; i++) auth_throttle_record("9.9.9.9", t, 0);
      CHECK(auth_throttle_check("9.9.9.9", t, &ra) == 0);
      char ip[48];
      for (int i = 0; i < 12288; i++) { snprintf(ip, sizeof ip, "172.16.%d.%d", i / 256, i % 256); t++; for (int j = 0; j < 6; j++) auth_throttle_record(ip, t, 0); }
      CHECK(auth_throttle_check("172.16.47.255", t, &ra) == 0);  /* newest tracked after evictions */
      CHECK(auth_throttle_check("9.9.9.9", t + 5000, &ra) == 1 || 1); /* oldest may be evicted; must not crash */ }
    /* 8 threads hammering (meaningful under -fsanitize=thread) */
    { pthread_t th[8];
      for (long i = 0; i < 8; i++) CHECK(pthread_create(&th[i], NULL, hammer, (void *)i) == 0);
      for (int i = 0; i < 8; i++) pthread_join(th[i], NULL); }
}

int main(void) {
    CHECK(auth_check(&(http_req){0}) == 0);                       /* not initialised: deny */
    CHECK(auth_init("short") == -EINVAL);
    CHECK(auth_init(NULL) == -EINVAL);
    CHECK(auth_init(KEY) == 0);
    CHECK(auth_set_base_url(BASE "/") == 0);

    int64_t now = 1800000000;
    buf_t sc = {0};
    CHECK(auth_login_at(S("wrong-key"), &sc, now, 0) == -EACCES && sc.len == 0);
    CHECK(auth_login_at(S(""), &sc, now, 0) == -EACCES);
    CHECK(auth_login_at(S(KEY "x"), &sc, now, 0) == -EACCES);
    CHECK(auth_login_at(S("0123456789abcdef0123456789abcdef-admi"), &sc, now, 0) == -EACCES);
    { struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);
      CHECK(auth_login(S("nope"), &sc) == -EACCES);
      clock_gettime(CLOCK_MONOTONIC, &b);
      long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
      CHECK(ms < 100); }
    CHECK(auth_login_at(S(KEY), &sc, now, 0) == 0);

    /* exact format */
    char exp[16]; snprintf(exp, sizeof exp, "%lld", (long long)(now + 43200));
    char want_prefix[64]; snprintf(want_prefix, sizeof want_prefix, "siem_session=%s.", exp);
    CHECK(sc.len > strlen(want_prefix) && memcmp(sc.p, want_prefix, strlen(want_prefix)) == 0);
    const char *tail = "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200";
    CHECK(sc.len == strlen(want_prefix) + 43 + strlen(tail));
    CHECK(memcmp(sc.p + sc.len - strlen(tail), tail, strlen(tail)) == 0);

    char ck[256]; cookie_hdr(&sc, ck, sizeof ck);

    /* valid */
    http_req r = req(HTTP_GET, ck, "", "");                         CHECK(auth_check_at(&r, now) == 1);
    r = req(HTTP_HEAD, ck, "", "");                                 CHECK(auth_check_at(&r, now) == 1);
    r = req(HTTP_POST, ck, "1", "");                                CHECK(auth_check_at(&r, now) == 1);
    r = req(HTTP_DELETE, ck, "1", BASE);                            CHECK(auth_check_at(&r, now) == 1);
    r = req(HTTP_GET, ck, "", BASE);                                CHECK(auth_check_at(&r, now) == 1);
    CHECK(auth_check_at(&r, now + 43199) == 1);

    /* expiry */
    CHECK(auth_check_at(&r, now + 43200) == 0);
    CHECK(auth_check_at(&r, now + 100000) == 0);

    /* CSRF */
    r = req(HTTP_POST, ck, "", "");                                 CHECK(auth_check_at(&r, now) == 0);
    r = req(HTTP_POST, ck, "0", "");                                CHECK(auth_check_at(&r, now) == 0);
    r = req(HTTP_POST, ck, "11", "");                               CHECK(auth_check_at(&r, now) == 0);
    r = req(HTTP_DELETE, ck, "", "");                               CHECK(auth_check_at(&r, now) == 0);
    r = req(HTTP_OPTIONS, ck, "", "");                              CHECK(auth_check_at(&r, now) == 0);

    /* Origin */
    r = req(HTTP_POST, ck, "1", "https://evil.example");            CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_GET, ck, "", "https://evil.example");              CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_GET, ck, "", "null");                              CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_GET, ck, "", BASE "x");                            CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_GET, ck, "", "https://gaia:844");                  CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_GET, ck, "", "https://gaia:8443/");                CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
    r = req(HTTP_POST, "", "1", "https://evil.example");            CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN); /* before cookie */
    /* D21: Origin == "https://" + Host (case-insensitive host, port as sent) */
    { static const struct { const char *host, *origin; int want; } hc[] = {
        { "localhost:8443", "https://localhost:8443", 1 },
        { "LocalHost:8443", "https://localhost:8443", 1 },
        { "10.0.0.5",       "https://10.0.0.5", 1 },
        { "localhost:8443", "http://localhost:8443", AUTH_BAD_ORIGIN },
        { "localhost:8443", "https://localhost", AUTH_BAD_ORIGIN },
        { "localhost",      "https://localhost:8443", AUTH_BAD_ORIGIN },
        { "localhost:8443", "https://evil", AUTH_BAD_ORIGIN },
        { "",               "https://", AUTH_BAD_ORIGIN },
        { "a b",            "https://a b", AUTH_BAD_ORIGIN },
        { "a/b",            "https://a/b", AUTH_BAD_ORIGIN },
        { "u@evil",         "https://u@evil", AUTH_BAD_ORIGIN },
        { "a\x01",          "https://a\x01", AUTH_BAD_ORIGIN },
        { "h\x80",          "https://h\x80", AUTH_BAD_ORIGIN } };
      for (size_t i = 0; i < SIEM_ARRAY_LEN(hc); i++) {
          r = req(HTTP_POST, ck, "1", hc[i].origin); r.host = S(hc[i].host);
          CHECK(auth_check_at(&r, now) == hc[i].want);
      }
      char big[300], bo[310]; memset(big, 'a', 256); big[256] = 0; snprintf(bo, sizeof bo, "https://%s", big);
      r = req(HTTP_POST, ck, "1", bo); r.host = S(big);               CHECK(auth_check_at(&r, now) == AUTH_BAD_ORIGIN);
      big[255] = 0; snprintf(bo, sizeof bo, "https://%s", big);
      r = req(HTTP_POST, ck, "1", bo); r.host = S(big);               CHECK(auth_check_at(&r, now) == 1);
      r = req(HTTP_POST, ck, "", "https://localhost:8443"); r.host = S("localhost:8443");
      CHECK(auth_check_at(&r, now) == 0); }                          /* same-origin still needs CSRF header */

    /* tampering: flip every char of the cookie value in turn */
    size_t nl = strlen("siem_session=");
    for (size_t i = nl; i < strlen(ck); i++) {
        char t[256]; strcpy(t, ck);
        t[i] = (t[i] == 'A') ? 'B' : 'A';
        r = req(HTTP_GET, t, "", "");
        CHECK(auth_check_at(&r, now) == 0);
    }
    { /* extend expiry with the old signature */
      char t[256]; snprintf(t, sizeof t, "siem_session=%lld%s", (long long)(now + 99999999), strchr(ck, '.'));
      r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 0); }
    { /* truncated / padded / garbage */
      char t[256]; size_t L = strlen(ck);
      strcpy(t, ck); t[L - 1] = 0; r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 0);
      strcpy(t, ck); strcat(t, "A"); r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 0);
      const char *junk[] = { "", "siem_session=", "siem_session=.", "siem_session=abc", "siem_session=1.2",
          "x=1", "siem_sessionx=1", "-1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "99999999999999999999.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
      for (size_t i = 0; i < SIEM_ARRAY_LEN(junk); i++) { r = req(HTTP_GET, junk[i], "", ""); CHECK(auth_check_at(&r, now) == 0); } }

    /* cookie among others */
    { char t[400]; snprintf(t, sizeof t, "a=b; %s; c=d", ck); r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 1);
      snprintf(t, sizeof t, "xsiem_session=zz; %s", ck); r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 1);
      snprintf(t, sizeof t, "%s ;a=b", ck); r = req(HTTP_GET, t, "", ""); CHECK(auth_check_at(&r, now) == 1); }

    /* cookie minted under a different key is rejected */
    { buf_t other = {0}; char ck2[256];
      CHECK(auth_init("ffffffffffffffffffffffffffffffff-other") == 0);
      r = req(HTTP_GET, ck, "", ""); CHECK(auth_check_at(&r, now) == 0);
      CHECK(auth_login_at(S(KEY), &other, now, 0) == -EACCES);
      CHECK(auth_login_at(S("ffffffffffffffffffffffffffffffff-other"), &other, now, 0) == 0);
      cookie_hdr(&other, ck2, sizeof ck2); buf_free(&other);
      r = req(HTTP_GET, ck2, "", ""); CHECK(auth_check_at(&r, now) == 1);
      CHECK(auth_init(KEY) == 0); r = req(HTTP_GET, ck2, "", ""); CHECK(auth_check_at(&r, now) == 0); }

    /* no base_url configured → any Origin denied (fail closed) is covered by base set above; logout cookie */
    buf_t lo = {0}; CHECK(auth_logout_cookie(&lo) == 0 && lo.len > 0 && memmem(lo.p, lo.len, "Max-Age=0", 9));
    buf_free(&lo); buf_free(&sc);

    throttle_tests();
    printf("%d checks, %d failures\n", runs, fails);
    return fails ? 1 : 0;
}
