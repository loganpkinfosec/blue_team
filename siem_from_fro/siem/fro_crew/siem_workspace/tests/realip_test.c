/* realip_test.c — M6 X-Real-IP parsing + trust rule (http_real_ip). OWNER: crew-2. */
#include "../server/src/http.h"  /* internal parser API (http_parse, http_real_ip) */
#include <stdio.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static http_parsed P;
/* Parse a request with the given X-Real-IP header line ("" = none), set the TCP peer, apply the rule. */
static const char *ip(const char *hdr, const char *peer, int trust) {
    char req[512];
    int n = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: x\r\n%s\r\n", hdr);
    if (n < 0 || (size_t)n >= sizeof req || http_parse((const uint8_t *)req, (size_t)n, 1024, &P) != 0) return "PARSE";
    snprintf(P.req.peer_ip, sizeof P.req.peer_ip, "%s", peer);
    http_real_ip(&P.req, trust);
    return P.req.peer_ip;
}
#define IS(a, b) (strcmp((a), (b)) == 0)

int main(void) {
    CHECK(IS(ip("X-Real-IP: 203.0.113.7\r\n", "127.0.0.1", 1), "203.0.113.7"));
    CHECK(IS(ip("x-real-ip: 2001:db8::1\r\n", "127.0.0.1", 1), "2001:db8::1"));
    CHECK(IS(ip("X-Real-IP: 203.0.113.7\r\n", "127.0.0.1", 0), "127.0.0.1"));   /* trust_proxy off */
    CHECK(IS(ip("X-Real-IP: 203.0.113.7\r\n", "198.51.100.2", 1), "198.51.100.2")); /* peer not the proxy */
    CHECK(IS(ip("X-Real-IP: ::1\r\n", "::1", 1), "::1"));                         /* only 127.0.0.1 is trusted */
    CHECK(IS(ip("", "127.0.0.1", 1), "127.0.0.1"));                                /* header absent */
    CHECK(IS(ip("X-Real-IP: evil\r\n", "127.0.0.1", 1), "127.0.0.1"));            /* not an IP literal */
    CHECK(IS(ip("X-Real-IP: 1.2.3.4, 5.6.7.8\r\n", "127.0.0.1", 1), "127.0.0.1"));
    CHECK(IS(ip("X-Real-IP: 1.2.3.4x\r\n", "127.0.0.1", 1), "127.0.0.1"));
    CHECK(IS(ip("X-Real-IP: 0000:0000:0000:0000:0000:ffff:255.255.255.255:1\r\n", "127.0.0.1", 1), "127.0.0.1")); /* too long */
    CHECK(IS(ip("X-Real-IP: 1.2.3.4\r\nX-Real-IP: 5.6.7.8\r\n", "127.0.0.1", 1), "PARSE")); /* duplicate -> 400 */
    CHECK(P.err_status == 400);
    printf("realip_test: %d/%d passed\n", g_run - g_fail, g_run);
    return g_fail != 0;
}
