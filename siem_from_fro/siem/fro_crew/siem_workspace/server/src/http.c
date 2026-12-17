/* http.c — own HTTP/1.1 request parser and response serializer. OWNER: crew-1.
 * Network input is hostile: strict CRLF, no obs-fold, no duplicate framing headers,
 * TE+CL rejected, bounded sizes, path decoded exactly once into a private buffer. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "http.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <time.h>

/* ---------- small helpers ---------- */

static inline int is_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return 1;
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
    case '-': case '.': case '^': case '_': case '`': case '|': case '~': return 1;
    default: return 0;
    }
}

static inline int lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

/* case-insensitive compare of (p,n) against lowercase literal */
static inline int ieq(const char *p, size_t n, const char *lit) {
    size_t ln = strlen(lit);
    if (n != ln) return 0;
    for (size_t i = 0; i < n; i++)
        if (lower((unsigned char)p[i]) != lit[i]) return 0;
    return 1;
}

static inline int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int fail(http_parsed *o, int status) { o->err_status = status; return -EINVAL; }

/* Percent-decode `raw` into dst (cap HTTP_MAX_PATH). Returns decoded length or -1 if unsafe. */
static int decode_path(str_t raw, char *dst) {
    size_t o = 0;
    for (size_t i = 0; i < raw.n; i++) {
        unsigned char c = (unsigned char)raw.p[i];
        if (c == '%') {
            if (i + 2 >= raw.n) return -1; /* need two hex digits */
            int h = hexval((unsigned char)raw.p[i + 1]), l = hexval((unsigned char)raw.p[i + 2]);
            if (h < 0 || l < 0) return -1;
            c = (unsigned char)((h << 4) | l);
            i += 2;
            if (c == '/') return -1; /* encoded slash */
        }
        if (c == 0 || c < 0x20 || c == 0x7f || c == '\\') return -1; /* NUL, controls, backslash */
        if (o >= HTTP_MAX_PATH) return -1;
        dst[o++] = (char)c;
    }
    dst[o] = '\0';
    /* reject ".." path segments (after the single decode) */
    size_t i = 0;
    while (i < o) {
        size_t j = i;
        while (j < o && dst[j] != '/') j++;
        if (j - i == 2 && dst[i] == '.' && dst[i + 1] == '.') return -1;
        i = j + 1;
    }
    return (int)o;
}

static int parse_method(const char *p, size_t n) {
    if (n == 3 && memcmp(p, "GET", 3) == 0) return HTTP_GET;
    if (n == 4 && memcmp(p, "POST", 4) == 0) return HTTP_POST;
    if (n == 4 && memcmp(p, "HEAD", 4) == 0) return HTTP_HEAD;
    if (n == 3 && memcmp(p, "PUT", 3) == 0) return HTTP_PUT;
    if (n == 5 && memcmp(p, "PATCH", 5) == 0) return HTTP_PATCH;   /* M13 PATCH /api/webhooks/{id} */
    if (n == 6 && memcmp(p, "DELETE", 6) == 0) return HTTP_DELETE;
    if (n == 7 && memcmp(p, "OPTIONS", 7) == 0) return HTTP_OPTIONS;
    return 0;
}

/* Connection header: scan comma-separated tokens for close / keep-alive. */
static void parse_connection(str_t v, int *close_tok, int *ka_tok, int *up_tok) {
    size_t i = 0;
    while (i < v.n) {
        while (i < v.n && (v.p[i] == ' ' || v.p[i] == '\t' || v.p[i] == ',')) i++;
        size_t j = i;
        while (j < v.n && v.p[j] != ',' && v.p[j] != ' ' && v.p[j] != '\t') j++;
        if (ieq(v.p + i, j - i, "close")) *close_tok = 1;
        else if (ieq(v.p + i, j - i, "keep-alive")) *ka_tok = 1;
        else if (ieq(v.p + i, j - i, "upgrade")) *up_tok = 1;
        i = j;
    }
}

/* ---------- parser ---------- */

int http_parse(const uint8_t *buf, size_t len, size_t max_body, http_parsed *out) {
    const char *b = (const char *)buf;
    out->err_status = 0; out->need = 0; out->head_len = 0; out->content_len = 0; out->consumed = 0;
    out->ws_upgrade = 0; out->ws_key = out->ws_ver = (str_t){ "", 0 };
    memset(&out->req, 0, sizeof out->req);

    /* 1. locate end of head, bounded */
    size_t lim = len < HTTP_MAX_HEADER_BYTES ? len : HTTP_MAX_HEADER_BYTES;
    const char *end = lim >= 4 ? (const char *)memmem(b, lim, "\r\n\r\n", 4) : NULL;
    if (!end) {
        if (len >= HTTP_MAX_HEADER_BYTES) return fail(out, 431);
        /* early garbage rejection: first byte must be a letter */
        if (len > 0 && !((b[0] >= 'A' && b[0] <= 'Z'))) return fail(out, 400);
        return HTTP_PARSE_MORE;
    }
    size_t head_len = (size_t)(end - b) + 4;

    /* 2. strict character scan: no NUL/controls (except CR LF HT), CR only before LF, LF only after CR */
    for (size_t i = 0; i < head_len; i++) {
        unsigned char c = (unsigned char)b[i];
        if (c == '\r') { if (i + 1 >= head_len || b[i + 1] != '\n') return fail(out, 400); }
        else if (c == '\n') { if (i == 0 || b[i - 1] != '\r') return fail(out, 400); }
        else if (c == 0 || (c < 0x20 && c != '\t') || c == 0x7f) return fail(out, 400);
    }

    /* 3. request line */
    const char *p = b, *eol = memchr(p, '\r', head_len);
    if (!eol) return fail(out, 400);
    const char *sp1 = memchr(p, ' ', (size_t)(eol - p));
    if (!sp1) return fail(out, 400);
    const char *sp2 = memchr(sp1 + 1, ' ', (size_t)(eol - sp1 - 1));
    if (!sp2) return fail(out, 400);
    if (memchr(sp2 + 1, ' ', (size_t)(eol - sp2 - 1))) return fail(out, 400);

    int method = parse_method(p, (size_t)(sp1 - p));
    if (!method) return fail(out, 405);

    str_t target = { sp1 + 1, (size_t)(sp2 - sp1 - 1) };
    str_t ver = { sp2 + 1, (size_t)(eol - sp2 - 1) };
    int is11;
    if (ver.n == 8 && memcmp(ver.p, "HTTP/1.1", 8) == 0) is11 = 1;
    else if (ver.n == 8 && memcmp(ver.p, "HTTP/1.0", 8) == 0) is11 = 0;
    else if (ver.n >= 5 && memcmp(ver.p, "HTTP/", 5) == 0) return fail(out, 505);
    else return fail(out, 400);

    if (target.n == 0 || target.p[0] != '/') return fail(out, 400); /* no absolute-form / '*' / CONNECT */
    if (target.n > HTTP_MAX_PATH) return fail(out, 414);

    const char *q = memchr(target.p, '?', target.n);
    str_t rawpath = q ? (str_t){ target.p, (size_t)(q - target.p) } : target;
    str_t query = q ? (str_t){ q + 1, (size_t)(target.p + target.n - q - 1) } : (str_t){ target.p + target.n, 0 };
    if (memchr(target.p, '#', target.n)) return fail(out, 400);

    int plen = decode_path(rawpath, out->path_buf);
    if (plen < 0) return fail(out, 400);

    out->req.method = method;
    out->req.path = (str_t){ out->path_buf, (size_t)plen };
    out->req.query = query;
    out->req.cookie = (str_t){ "", 0 };
    out->req.origin = (str_t){ "", 0 };
    out->req.csrf = (str_t){ "", 0 };
    out->req.host = (str_t){ "", 0 };
    out->req.content_type = (str_t){ "", 0 };

    /* 4. headers */
    int seen_cl = 0, seen_te = 0, seen_host = 0, seen_ct = 0, seen_ck = 0, seen_or = 0, seen_cs = 0, seen_ri = 0;
    int conn_close = 0, conn_ka = 0, conn_up = 0, up_ws = 0, nhdr = 0;
    size_t cl = 0;
    const char *line = eol + 2;
    const char *head_end = b + head_len; /* points past final CRLF */
    while (line < head_end - 2) {
        const char *le = memchr(line, '\r', (size_t)(head_end - line));
        if (!le) return fail(out, 400);
        if (line == le) break; /* empty line: end */
        if (++nhdr > HTTP_MAX_HEADERS) return fail(out, 431);
        if (*line == ' ' || *line == '\t') return fail(out, 400); /* obs-fold */
        const char *colon = memchr(line, ':', (size_t)(le - line));
        if (!colon || colon == line) return fail(out, 400);
        for (const char *c = line; c < colon; c++)
            if (!is_tchar((unsigned char)*c)) return fail(out, 400); /* incl. space before colon */
        size_t nn = (size_t)(colon - line);
        const char *vs = colon + 1, *ve = le;
        while (vs < ve && (*vs == ' ' || *vs == '\t')) vs++;
        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        str_t val = { vs, (size_t)(ve - vs) };

        if (ieq(line, nn, "content-length")) {
            if (seen_cl) return fail(out, 400);
            seen_cl = 1;
            if (val.n == 0 || val.n > 10) return fail(out, 400);
            uint64_t v = 0;
            for (size_t i = 0; i < val.n; i++) {
                if (val.p[i] < '0' || val.p[i] > '9') return fail(out, 400);
                v = v * 10 + (uint64_t)(val.p[i] - '0');
            }
            if (v > (uint64_t)max_body) return fail(out, 413);
            cl = (size_t)v;
        } else if (ieq(line, nn, "transfer-encoding")) {
            seen_te = 1;
        } else if (ieq(line, nn, "host")) {
            if (seen_host) return fail(out, 400);
            seen_host = 1; out->req.host = val;
        } else if (ieq(line, nn, "content-type")) {
            if (seen_ct) return fail(out, 400);
            seen_ct = 1; out->req.content_type = val;
        } else if (ieq(line, nn, "cookie")) {
            if (seen_ck) return fail(out, 400);
            seen_ck = 1; out->req.cookie = val;
        } else if (ieq(line, nn, "origin")) {
            if (seen_or) return fail(out, 400);
            seen_or = 1; out->req.origin = val;
        } else if (ieq(line, nn, "x-siem-csrf")) {
            if (seen_cs) return fail(out, 400);
            seen_cs = 1; out->req.csrf = val;
        } else if (ieq(line, nn, "x-real-ip")) {
            if (seen_ri) return fail(out, 400);
            seen_ri = 1; out->req.real_ip = val;
        } else if (ieq(line, nn, "connection")) {
            parse_connection(val, &conn_close, &conn_ka, &conn_up);
        } else if (ieq(line, nn, "upgrade")) {
            up_ws |= ieq(val.p, val.n, "websocket");
        } else if (ieq(line, nn, "sec-websocket-key")) {
            if (out->ws_key.n) return fail(out, 400);
            out->ws_key = val;
        } else if (ieq(line, nn, "sec-websocket-version")) {
            if (out->ws_ver.n) return fail(out, 400);
            out->ws_ver = val;
        }
        line = le + 2;
    }

    if (seen_te) return fail(out, seen_cl ? 400 : 501); /* chunked/any TE unsupported; TE+CL = smuggling */
    if (is11 && !seen_host) return fail(out, 400);

    out->head_len = head_len;
    out->content_len = cl;
    out->keepalive = is11 ? !conn_close : (conn_ka && !conn_close);
    out->ws_upgrade = is11 && up_ws && conn_up;
    if (cl > SIZE_MAX - head_len) return fail(out, 413);
    out->need = head_len + cl;
    if (len < out->need) return HTTP_PARSE_MORE;

    out->req.body = buf + head_len;
    out->req.body_len = cl;
    out->consumed = out->need;
    return HTTP_PARSE_DONE;
}

/* ---------- responses ---------- */

const char *http_status_text(int s) {
    switch (s) {
    case 200: return "OK"; case 201: return "Created"; case 202: return "Accepted";
    case 204: return "No Content"; case 301: return "Moved Permanently"; case 304: return "Not Modified";
    case 400: return "Bad Request"; case 401: return "Unauthorized"; case 403: return "Forbidden";
    case 404: return "Not Found"; case 405: return "Method Not Allowed"; case 408: return "Request Timeout";
    case 411: return "Length Required"; case 413: return "Content Too Large"; case 414: return "URI Too Long";
    case 429: return "Too Many Requests"; case 426: return "Upgrade Required"; case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error"; case 501: return "Not Implemented";
    case 503: return "Service Unavailable"; case 505: return "HTTP Version Not Supported";
    default: return "Unknown";
    }
}

static const char SEC_HEADERS[] =
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Cache-Control: no-store\r\n";

/* Per-thread, per-second cached IMF-fixdate. */
static const char *http_date(void) {
    static __thread time_t cached_t;
    static __thread char cached[40];
    static const char *const wd[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char *const mo[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    time_t now = time(NULL);
    if (now != cached_t || !cached[0]) {
        struct tm tm;
        if (!gmtime_r(&now, &tm)) { snprintf(cached, sizeof cached, "Thu, 01 Jan 1970 00:00:00 GMT"); return cached; }
        snprintf(cached, sizeof cached, "%s, %02d %s %04d %02d:%02d:%02d GMT", wd[tm.tm_wday % 7], tm.tm_mday,
                 mo[tm.tm_mon % 12], tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
        cached_t = now;
    }
    return cached;
}

int http_resp_write(buf_t *out, const http_resp *r, int keepalive, int head_only) {
    char tmp[256];
    int status = r->status ? r->status : 200;
    int n = snprintf(tmp, sizeof tmp, "HTTP/1.1 %d %s\r\nDate: %s\r\n", status, http_status_text(status), http_date());
    if (n < 0 || (size_t)n >= sizeof tmp) return -EIO;
    int rc = buf_append(out, tmp, (size_t)n);
    if (rc) return rc;
    if (r->content_type && r->body.len) {
        n = snprintf(tmp, sizeof tmp, "Content-Type: %s\r\n", r->content_type);
        if (n < 0 || (size_t)n >= sizeof tmp) return -EIO;
        if ((rc = buf_append(out, tmp, (size_t)n))) return rc;
    }
    if (status != 204 && status != 304 && status >= 200) {
        n = snprintf(tmp, sizeof tmp, "Content-Length: %zu\r\n", r->body.len);
        if (n < 0 || (size_t)n >= sizeof tmp) return -EIO;
        if ((rc = buf_append(out, tmp, (size_t)n))) return rc;
    }
    if ((rc = buf_append(out, SEC_HEADERS, sizeof SEC_HEADERS - 1))) return rc;
    if (r->extra.len && (rc = buf_append(out, r->extra.p, r->extra.len))) return rc;
    if ((rc = buf_append_str(out, keepalive ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n"))) return rc;
    if (!head_only && r->body.len && status != 204 && status != 304)
        if ((rc = buf_append(out, r->body.p, r->body.len))) return rc;
    return 0;
}

void http_resp_free(http_resp *r) { buf_free(&r->body); buf_free(&r->extra); r->nextra = 0; }

int resp_header(http_resp *r, const char *name, const char *value) {
    if (!r || !name || !value || !*name) return -EINVAL;
    if (r->nextra >= HTTP_MAX_EXTRA_HEADERS) return -ENOSPC;
    for (const char *c = name; *c; c++) if (!is_tchar((unsigned char)*c)) return -EINVAL;
    for (const char *c = value; *c; c++) {
        unsigned char u = (unsigned char)*c;
        if (u == '\r' || u == '\n' || u == 0 || (u < 0x20 && u != '\t') || u == 0x7f) return -EINVAL;
    }
    int rc = buf_append_str(&r->extra, name);
    if (!rc) rc = buf_append_str(&r->extra, ": ");
    if (!rc) rc = buf_append_str(&r->extra, value);
    if (!rc) rc = buf_append(&r->extra, "\r\n", 2);
    if (rc) return rc;
    r->nextra++;
    return 0;
}

int resp_json(http_resp *r, int status, const char *json, size_t n) {
    if (!r || (!json && n)) return -EINVAL;
    buf_reset(&r->body);
    int rc = buf_append(&r->body, json, n);
    if (rc) return rc;
    r->status = status;
    r->content_type = "application/json; charset=utf-8";
    return 0;
}

static int json_esc(buf_t *b, const char *s) {
    static const char hex[] = "0123456789abcdef";
    int rc = buf_append_byte(b, '"');
    for (; !rc && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { rc = buf_append_byte(b, '\\'); if (!rc) rc = buf_append_byte(b, c); }
        else if (c < 0x20 || c == 0x7f) {
            char e[6] = { '\\', 'u', '0', '0', hex[c >> 4], hex[c & 15] };
            rc = buf_append(b, e, sizeof e);
        } else rc = buf_append_byte(b, c);
    }
    return rc ? rc : buf_append_byte(b, '"');
}

int resp_error(http_resp *r, int status, const char *code, const char *msg) {
    if (!r) return -EINVAL;
    buf_reset(&r->body);
    int rc = buf_append_str(&r->body, "{\"error\":");
    if (!rc) rc = json_esc(&r->body, code ? code : "error");
    if (!rc) rc = buf_append_str(&r->body, ",\"message\":");
    if (!rc) rc = json_esc(&r->body, msg ? msg : "");
    if (!rc) rc = buf_append_byte(&r->body, '}');
    if (rc) return rc;
    r->status = status;
    r->content_type = "application/json; charset=utf-8";
    return 0;
}

/* M6 client IP: X-Real-IP wins only when trusted and the TCP peer is the local proxy, and only if it is
 * a well-formed IPv4/IPv6 literal; otherwise peer_ip stays the TCP peer. */
void http_real_ip(http_req *r, int trust_proxy) {
    char tmp[sizeof r->peer_ip];
    unsigned char a[16];
    if (!trust_proxy || strcmp(r->peer_ip, "127.0.0.1") != 0) return;
    if (!r->real_ip.p || r->real_ip.n == 0 || r->real_ip.n >= sizeof tmp) return;
    memcpy(tmp, r->real_ip.p, r->real_ip.n);
    tmp[r->real_ip.n] = 0;
    if (inet_pton(AF_INET, tmp, a) != 1 && inet_pton(AF_INET6, tmp, a) != 1) return;
    memcpy(r->peer_ip, tmp, r->real_ip.n + 1);
}
