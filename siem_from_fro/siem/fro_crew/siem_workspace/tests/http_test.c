/* http_test.c — parser/serializer/router unit tests. OWNER: crew-1. */
#include "http.h"
#include "router.h"
#include <stdio.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static http_parsed P;
static int parse(const char *s, size_t max_body) { return http_parse((const uint8_t *)s, strlen(s), max_body, &P); }
static int bad(const char *s, int status) { int r = parse(s, 1024); return r < 0 && P.err_status == status; }

static int h_ok(const http_req *r, http_resp *resp) { (void)r; return resp_json(resp, 200, "{}", 2); }
static int h_fail(const http_req *r, http_resp *resp) { (void)r; (void)resp; return -EIO; }

int main(void) {
    /* --- valid requests --- */
    CHECK(parse("GET /a/b?x=1&y=2 HTTP/1.1\r\nHost: gaia\r\nCookie: a=b\r\nOrigin: https://gaia:8443\r\nX-SIEM-CSRF: 1\r\n\r\n", 1024) == 0);
    CHECK(P.req.method == HTTP_GET && str_eq(P.req.path, "/a/b") && str_eq(P.req.query, "x=1&y=2"));
    CHECK(str_eq(P.req.cookie, "a=b") && str_eq(P.req.origin, "https://gaia:8443") && str_eq(P.req.csrf, "1"));
    CHECK(P.keepalive == 1);
    CHECK(parse("POST /hook/t HTTP/1.1\r\nhost: x\r\nContent-Type: application/json\r\ncontent-length: 5\r\n\r\nhello", 1024) == 0);
    CHECK(P.req.body_len == 5 && memcmp(P.req.body, "hello", 5) == 0 && str_eq(P.req.content_type, "application/json"));
    CHECK(P.consumed == P.need);
    /* incomplete body / head */
    CHECK(parse("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhel", 1024) == HTTP_PARSE_MORE && P.need > 0);
    CHECK(parse("GET / HTTP/1.1\r\nHost: x\r\n", 1024) == HTTP_PARSE_MORE);
    /* pipelining: consumed only the first */
    CHECK(parse("GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n", 1024) == 0);
    CHECK(str_eq(P.req.path, "/1") && P.consumed < strlen("GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n"));
    /* connection semantics */
    CHECK(parse("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 1) == 0 && P.keepalive == 0);
    CHECK(parse("GET / HTTP/1.0\r\n\r\n", 1) == 0 && P.keepalive == 0);
    CHECK(parse("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 1) == 0 && P.keepalive == 1);
    /* percent-decoding: single decode only */
    CHECK(parse("GET /a%20b%41 HTTP/1.1\r\nHost: x\r\n\r\n", 1) == 0 && str_eq(P.req.path, "/a bA"));
    CHECK(parse("GET /%2541 HTTP/1.1\r\nHost: x\r\n\r\n", 1) == 0 && str_eq(P.req.path, "/%41"));
    CHECK(parse("GET /a..b/c. HTTP/1.1\r\nHost: x\r\n\r\n", 1) == 0);

    /* --- hostile input --- */
    CHECK(bad("GET /../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a/%2e%2e/b HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a/%2E%2e HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%00b HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%2fb HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%2Fb HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%5cb HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a\\b HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%zz HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%4 HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /a%0d%0aX HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET * HTTP/1.1\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET /\r\n\r\n", 400));
    CHECK(bad("GET / HTTP/1.1 extra\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("GET / HTTP/2.0\r\nHost: x\r\n\r\n", 505));
    CHECK(bad("GET / FOO\r\nHost: x\r\n\r\n", 400));
    CHECK(bad("BREW / HTTP/1.1\r\nHost: x\r\n\r\n", 405));
    CHECK(bad("GET / HTTP/1.1\r\n\r\n", 400));                                   /* no Host on 1.1 */
    CHECK(bad("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400));             /* dup Host */
    CHECK(bad("GET / HTTP/1.1\nHost: x\n\n", 400) || parse("GET / HTTP/1.1\nHost: x\n\n", 1024) == HTTP_PARSE_MORE);
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\nFoo: y\r\n\r\n", 400));                /* bare LF */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\rFoo: y\r\n\r\n", 400));                /* bare CR */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nFoo : y\r\n\r\n", 400));             /* space before colon */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\n Foo: y\r\n\r\n", 400));             /* obs-fold */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nFoo\r\n\r\n", 400));                 /* no colon */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\n: y\r\n\r\n", 400));                 /* empty name */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nF\x01o: y\r\n\r\n", 400));
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nFoo: a\x01" "b\r\n\r\n", 400));       /* control in value */
    /* request smuggling shapes */
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +3\r\n\r\nabc", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3, 3\r\n\r\nabc", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: \r\n\r\n", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 501));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\n\r\n", 400));
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\n\r\n", 501));
    /* duplicate security-relevant headers */
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nOrigin: a\r\nOrigin: b\r\n\r\n", 400));
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nCookie: a\r\nCookie: b\r\n\r\n", 400));
    CHECK(bad("GET / HTTP/1.1\r\nHost: x\r\nX-SIEM-CSRF: 1\r\nx-siem-csrf: 1\r\n\r\n", 400));
    /* size limits */
    CHECK(bad("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1025\r\n\r\n", 413));
    CHECK(parse("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\n\r\n", 1024) == HTTP_PARSE_MORE);
    {
        static char big[HTTP_MAX_HEADER_BYTES + 64];
        memset(big, 'a', sizeof big);
        memcpy(big, "GET / HTTP/1.1\r\nHost: x\r\nX: ", 27);
        CHECK(http_parse((const uint8_t *)big, sizeof big, 1024, &P) < 0 && P.err_status == 431);
        /* terminator present but beyond the 16 KiB limit */
        memcpy(big + HTTP_MAX_HEADER_BYTES + 10, "\r\n\r\n", 4);
        CHECK(http_parse((const uint8_t *)big, sizeof big, 1024, &P) < 0 && P.err_status == 431);
        /* long target */
        static char lt[HTTP_MAX_PATH + 100];
        int n = snprintf(lt, sizeof lt, "GET /");
        memset(lt + n, 'b', HTTP_MAX_PATH + 10); n += HTTP_MAX_PATH + 10;
        snprintf(lt + n, sizeof lt - (size_t)n, " HTTP/1.1\r\nHost: x\r\n\r\n");
        CHECK(http_parse((const uint8_t *)lt, strlen(lt), 1024, &P) < 0 && P.err_status == 414);
    }
    {
        char many[8192]; size_t o = (size_t)snprintf(many, sizeof many, "GET / HTTP/1.1\r\nHost: x\r\n");
        for (int i = 0; i < 100; i++) o += (size_t)snprintf(many + o, sizeof many - o, "H%d: v\r\n", i);
        snprintf(many + o, sizeof many - o, "\r\n");
        CHECK(http_parse((const uint8_t *)many, strlen(many), 1024, &P) < 0 && P.err_status == 431);
    }
    /* garbage / binary / TLS-ClientHello-like first bytes fail fast */
    CHECK(bad("\x16\x03\x01\x02\x00\x01", 400));
    CHECK(http_parse((const uint8_t *)"\0\0\0\0\r\n\r\n", 8, 1024, &P) < 0);
    CHECK(http_parse((const uint8_t *)"", 0, 1024, &P) == HTTP_PARSE_MORE);
    /* idempotent: parse twice gives same path (no double decode) */
    CHECK(parse("GET /%2541 HTTP/1.1\r\nHost: x\r\n\r\n", 1) == 0 && parse("GET /%2541 HTTP/1.1\r\nHost: x\r\n\r\n", 1) == 0 && str_eq(P.req.path, "/%41"));

    /* --- responses --- */
    {
        http_resp r = {0};
        CHECK(resp_error(&r, 404, "not_found", "a \"q\"\n") == 0);
        CHECK(r.body.len > 0 && memmem(r.body.p, r.body.len, "\\\"q\\\"\\u000a", 11) != NULL);
        CHECK(resp_header(&r, "Set-Cookie", "a=b; HttpOnly") == 0);
        CHECK(resp_header(&r, "X-Bad", "a\r\nInjected: 1") == -EINVAL);
        CHECK(resp_header(&r, "Bad Name", "v") == -EINVAL);
        for (int i = 1; i < HTTP_MAX_EXTRA_HEADERS; i++) CHECK(resp_header(&r, "X-A", "1") == 0);
        CHECK(resp_header(&r, "X-A", "1") == -ENOSPC);
        buf_t out = {0};
        CHECK(http_resp_write(&out, &r, 0, 0) == 0);
        buf_append_byte(&out, 0);
        const char *s = (const char *)out.p;
        CHECK(strncmp(s, "HTTP/1.1 404 Not Found\r\n", 24) == 0);
        CHECK(strstr(s, "Strict-Transport-Security:") && strstr(s, "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'") &&
              strstr(s, "X-Content-Type-Options: nosniff") && strstr(s, "Referrer-Policy: no-referrer"));
        CHECK(strstr(s, "Content-Length:") && strstr(s, "Date: ") && strstr(s, "Connection: close") && strstr(s, "Set-Cookie: a=b; HttpOnly"));
        buf_free(&out);
        /* HEAD: headers + content-length but no body */
        buf_t ho = {0};
        CHECK(http_resp_write(&ho, &r, 1, 1) == 0 && memmem(ho.p, ho.len, "\r\n\r\n", 4) != NULL);
        CHECK(memcmp(ho.p + ho.len - 4, "\r\n\r\n", 4) == 0);
        buf_free(&ho);
        http_resp_free(&r);
        http_resp r2 = {0};
        r2.status = 204;
        buf_t o2 = {0};
        CHECK(http_resp_write(&o2, &r2, 1, 0) == 0);
        buf_append_byte(&o2, 0);
        CHECK(strstr((char *)o2.p, "Content-Length") == NULL && strstr((char *)o2.p, "Strict-Transport-Security"));
        buf_free(&o2);
    }

    /* --- router --- */
    {
        CHECK(router_add(HTTP_GET, "/ok", 0, h_ok) == 0);
        CHECK(router_add(HTTP_POST, "/hook/", ROUTE_PREFIX, h_ok) == 0);
        CHECK(router_add(HTTP_GET, "/boom", 0, h_fail) == 0);
        CHECK(router_add(HTTP_GET, "/api/secret", ROUTE_AUTH, h_ok) == 0);
        CHECK(router_add(0, "/x", 0, h_ok) == -EINVAL && router_add(HTTP_GET, "x", 0, h_ok) == -EINVAL);
        struct { int m; const char *p; int want; } T[] = {
            { HTTP_GET, "/ok", 200 }, { HTTP_HEAD, "/ok", 200 }, { HTTP_POST, "/ok", 405 },
            { HTTP_POST, "/hook/abc", 200 }, { HTTP_GET, "/hook/abc", 405 }, { HTTP_GET, "/boom", 500 },
            { HTTP_GET, "/api/secret", 401 }, { HTTP_GET, "/api/nothing", 404 }, { HTTP_POST, "/nope", 404 },
            { HTTP_GET, "/not-in-web-root-xyz.html", 404 },
        };
        for (size_t i = 0; i < SIEM_ARRAY_LEN(T); i++) {
            http_req rq = {0};
            rq.method = T[i].m; rq.path = str_from_cstr(T[i].p);
            http_resp rs = {0};
            CHECK(router_dispatch(&rq, &rs) == 0);
            if (rs.status != T[i].want) fprintf(stderr, "router %s -> %d want %d\n", T[i].p, rs.status, T[i].want);
            CHECK(rs.status == T[i].want);
            http_resp_free(&rs);
        }
        /* static handler: containment + dotfile + traversal-ish names */
        CHECK(router_set_web_root("../tests") == 0 || router_set_web_root("tests") == 0);
        const char *deny[] = { "/../PLAN.md", "/.hidden", "/dir/", "/http_test.c/", "/sub/.x" };
        for (size_t i = 0; i < SIEM_ARRAY_LEN(deny); i++) {
            http_req rq = {0}; rq.method = HTTP_GET; rq.path = str_from_cstr(deny[i]);
            http_resp rs = {0};
            CHECK(router_dispatch(&rq, &rs) == 0 && rs.status == 404);
            http_resp_free(&rs);
        }
        http_req rq = {0}; rq.method = HTTP_GET; rq.path = str_from_cstr("/http_test.c");
        http_resp rs = {0};
        CHECK(router_dispatch(&rq, &rs) == 0 && rs.status == 200 && rs.body.len > 100);
        http_resp_free(&rs);
    }

    printf("http_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
