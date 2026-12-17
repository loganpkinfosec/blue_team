/* http.h (internal) — HTTP/1.1 parser + response serializer. OWNER: crew-1.
 * Includes the public contract header. */
#ifndef SIEM_HTTP_INT_H
#define SIEM_HTTP_INT_H

#include "../include/http.h"

#define HTTP_MAX_HEADER_BYTES 16384   /* request line + headers + final CRLF */
#define HTTP_MAX_HEADERS      100
#define HTTP_MAX_PATH         2048

#define HTTP_PARSE_DONE 0
#define HTTP_PARSE_MORE 1

/* Result of http_parse(). The struct must not be moved/copied after a successful parse because
 * req.path points into path_buf. req.* str_t's (other than path) point into the input buffer. */
typedef struct http_parsed {
    http_req req;
    size_t head_len;       /* bytes of request line + headers incl. final CRLF (valid when known) */
    size_t content_len;
    size_t need;           /* total bytes needed for this request once the head is known, else 0 */
    size_t consumed;       /* on DONE: bytes of buf used by this request */
    int keepalive;
    int err_status;        /* on error (<0 return): HTTP status to send (400, 413, 431, ...) */
    int ws_upgrade;        /* D41: "Upgrade: websocket" + Connection token "upgrade" both present */
    str_t ws_key, ws_ver;  /* raw Sec-WebSocket-Key / -Version, may be empty */
    char path_buf[HTTP_MAX_PATH + 1];
} http_parsed;

/* Pure/idempotent: does not modify buf; safe to call again with more data.
 * Returns HTTP_PARSE_DONE, HTTP_PARSE_MORE, or -EINVAL with out->err_status set. */
int http_parse(const uint8_t *buf, size_t len, size_t max_body, http_parsed *out);

/* Serialize status line + headers (+ body unless head_only) incl. security headers. */
int http_resp_write(buf_t *out, const http_resp *r, int keepalive, int head_only);
void http_resp_free(http_resp *r);
/* M6: replace req->peer_ip with a valid X-Real-IP iff trust_proxy and the peer is 127.0.0.1. */
void http_real_ip(http_req *r, int trust_proxy);
const char *http_status_text(int status);

#endif
