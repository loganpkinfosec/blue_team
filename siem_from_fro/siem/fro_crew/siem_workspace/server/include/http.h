/* http.h — public HTTP/router contract (PLAN.md "http.h"). OWNER: crew-1.
 * Extension vs PLAN.md: http_resp has two trailing fields (extra header storage) used by
 * resp_header(). Handlers MUST zero-init http_resp (the server does) and never touch them. */
#ifndef SIEM_HTTP_H
#define SIEM_HTTP_H

#include "common.h"

struct mongo_conn;

enum http_method { HTTP_GET = 1, HTTP_POST, HTTP_DELETE, HTTP_OPTIONS, HTTP_PUT, HTTP_PATCH, HTTP_HEAD };   /* HEAD stays last: router bounds-checks against it */

typedef struct http_req {
    int method;
    str_t path;            /* decoded-safe: no "..", no NUL; starts with '/' */
    str_t query;           /* raw query string without '?', may be empty */
    str_t content_type;
    const uint8_t *body; size_t body_len;
    char peer_ip[46];      /* NUL-terminated textual IP */
    str_t cookie;          /* raw Cookie header, may be empty */
    str_t origin;          /* raw Origin header, may be empty */
    str_t csrf;            /* raw X-SIEM-CSRF header, may be empty */
    str_t host;            /* raw Host header, may be empty (HTTP/1.0) */
    struct mongo_conn *db; /* this worker's DB connection */
    str_t real_ip;         /* raw X-Real-IP header, may be empty; see http_real_ip (M6) */
} http_req;

typedef struct http_resp {
    int status;
    const char *content_type; /* static string */
    buf_t body;               /* handler appends; server frees */
    buf_t extra;              /* (crew-1 internal) serialized extra headers */
    int nextra;               /* (crew-1 internal) count, max 8 */
} http_resp;

typedef int (*http_handler)(const http_req *req, http_resp *resp); /* return 0, or <0 → 500 */

#define ROUTE_PREFIX 1
#define ROUTE_AUTH   2   /* router calls auth_check(req) first; 401 if 0, 403 if <0 (bad Origin) */

#define HTTP_MAX_EXTRA_HEADERS 8

int router_add(int method, const char *path, int flags, http_handler h);
int resp_header(http_resp *r, const char *name, const char *value);
int resp_json(http_resp *r, int status, const char *json, size_t n);
int resp_error(http_resp *r, int status, const char *code, const char *msg);

#endif /* SIEM_HTTP_H */
