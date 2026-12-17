/* ws.c — RFC 6455 server side for /hook/<token> ingest (PLAN.md M7 D41-D44). OWNER: crew-2.
 * Every client frame is hostile: lengths are bounded before any copy, payloads are unmasked in place. */
#include "ws.h"
#include "http.h"
#include <openssl/evp.h>

static const char GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static inline int b64ch(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
}

int ws_handshake(str_t key, str_t ver, char accept[29]) {
    if (ver.n != 2 || memcmp(ver.p, "13", 2) != 0) return 426;
    /* base64 of exactly 16 bytes = 22 alphabet chars + "==" */
    if (key.n != 24 || key.p[22] != '=' || key.p[23] != '=') return 400;
    for (size_t i = 0; i < 22; i++) if (!b64ch(key.p[i])) return 400;
    uint8_t in[24 + sizeof GUID - 1], md[EVP_MAX_MD_SIZE];
    unsigned mdn = 0;
    memcpy(in, key.p, 24);
    memcpy(in + 24, GUID, sizeof GUID - 1);
    if (EVP_Digest(in, sizeof in, md, &mdn, EVP_sha1(), NULL) != 1 || mdn != 20) return 400;
    char tmp[28];
    if (b64url_encode(md, 20, tmp) != 27) return 400;
    for (int i = 0; i < 27; i++) accept[i] = tmp[i] == '-' ? '+' : tmp[i] == '_' ? '/' : tmp[i];   /* url → standard alphabet */
    accept[27] = '=';
    accept[28] = '\0';
    return 0;
}

int ws_open(ws_conn *s, const http_req *req, str_t key, str_t ver, http_resp *resp, buf_t *out) {
    char acc[29];
    int st = ws_handshake(key, ver, acc);
    if (st == 426) {
        (void)resp_error(resp, 426, "upgrade_required", "WebSocket version 13 required");
        (void)resp_header(resp, "Sec-WebSocket-Version", "13");
        return 0;
    }
    if (st) { (void)resp_error(resp, 400, "bad_request", "bad WebSocket handshake"); return 0; }
    str_t tok = { req->path.p + 6, req->path.n - 6 };   /* caller matched the "/hook/" prefix */
    int rc = hook_resolve(req, resp, tok, 1, &s->pin);
    if (rc < 0) (void)resp_error(resp, 500, "internal", "internal error");
    if (rc != 1) return 0;   /* resp: the same 404 / 503 a POST gets */
    rc = buf_append_str(out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    if (!rc) rc = buf_append(out, acc, 28);
    if (!rc) rc = buf_append_str(out, "\r\n\r\n");
    if (rc) return rc;
    memcpy(s->tok, tok.p, TOKEN_STR_LEN);
    memcpy(s->peer, req->peer_ip, sizeof s->peer);
    s->on = 1;
    return 1;
}

long ws_frame_parse(uint8_t *b, size_t n, size_t max, ws_frame *f, size_t *need) {
    *need = 2;
    if (n < 2) return 0;
    int op = b[0] & 0x0F, ctl = op & 8;
    if (b[0] & 0x70) return -1002;                               /* RSV bits: no extension negotiated */
    if (op > 2 && op != 8 && op != 9 && op != 10) return -1002;
    if (!(b[1] & 0x80)) return -1002;                            /* client frames must be masked */
    uint64_t len = b[1] & 0x7F;
    size_t h = 2;
    if (len == 126) h = 4; else if (len == 127) h = 10;
    if (n < h + 4) { *need = h + 4; return 0; }
    if (len == 126) {
        len = (uint64_t)b[2] << 8 | b[3];
        if (len < 126) return -1002;                             /* non-minimal length encoding */
    } else if (len == 127) {
        len = 0;
        for (int i = 2; i < 10; i++) len = len << 8 | b[i];
        if (len >> 63 || len < 65536) return -1002;
    }
    f->fin = b[0] >> 7;
    if (ctl && (!f->fin || len > 125)) return -1002;
    if (!ctl && len > max) return -1009;                         /* control frames are capped at 125 above */
    const uint8_t *mk = b + h;
    h += 4;
    if (n - h < len) { *need = h + (size_t)len; return 0; }
    f->op = op;
    f->p = b + h;
    f->len = (size_t)len;
    for (size_t i = 0; i < f->len; i++) f->p[i] ^= mk[i & 3];
    return (long)(h + f->len);
}

int ws_write(buf_t *out, int op, const void *p, size_t n) {
    uint8_t h[10];
    size_t hl = 2;
    h[0] = (uint8_t)(0x80 | op);
    if (n < 126) h[1] = (uint8_t)n;
    else if (n <= 0xFFFF) { h[1] = 126; h[2] = (uint8_t)(n >> 8); h[3] = (uint8_t)n; hl = 4; }
    else { h[1] = 127; for (int i = 0; i < 8; i++) h[2 + i] = (uint8_t)((uint64_t)n >> (56 - 8 * i)); hl = 10; }
    int rc = buf_append(out, h, hl);
    return rc ? rc : n ? buf_append(out, p, n) : 0;
}

int ws_close(ws_conn *s, buf_t *out, unsigned code) {
    uint8_t c[2] = { (uint8_t)(code >> 8), (uint8_t)code };
    s->closing = 1;
    return ws_write(out, 8, c, 2) ? -ENOMEM : WS_DONE;
}

/* D43: one complete data message = one event through the POST ingest path; the reply frame is the POST body. */
static int ws_message(ws_conn *s, buf_t *wb, struct mongo_conn *db, int op, const uint8_t *m, size_t n) {
    if (op == 1 && !utf8_valid(m, n)) return ws_close(s, wb, 1007);
    size_t i = 0;
    while (i < n && (m[i] == ' ' || m[i] == '\t' || m[i] == '\r' || m[i] == '\n')) i++;
    /* No Content-Type on a frame: text that looks like JSON gets the parsed `body` copy like a JSON POST. */
    const char *ct = op == 2 ? "application/octet-stream" : i < n && (m[i] == '{' || m[i] == '[') ? "application/json" : "text/plain";
    http_req rq;
    memset(&rq, 0, sizeof rq);
    memcpy(rq.peer_ip, s->peer, sizeof rq.peer_ip);
    rq.db = db;
    rq.body = m;
    rq.body_len = n;
    rq.content_type = (str_t){ ct, strlen(ct) };
    http_resp resp = { 0 };
    int rc = hook_ingest(&rq, &resp, (str_t){ s->tok, TOKEN_STR_LEN }, &s->pin);
    if (rc == HOOK_GONE) { http_resp_free(&resp); return ws_close(s, wb, 1008); }
    if (rc == HOOK_PENDING) { http_resp_free(&resp); return WS_PENDING; }
    if (rc < 0 && resp_error(&resp, 500, "internal", "internal error") != 0) { http_resp_free(&resp); return -ENOMEM; }
    rc = ws_write(wb, 1, resp.body.p, resp.body.len);
    http_resp_free(&resp);
    return rc ? rc : WS_NEXT;
}

/* RFC 6455 §7.4: codes a peer may send (1004-1006, 1015 and unassigned 1xxx/2xxx are not). */
static inline int close_code_ok(unsigned c) { return (c >= 1000 && c <= 1003) || (c >= 1007 && c <= 1011) || (c >= 3000 && c <= 4999); }

int ws_step(ws_conn *s, buf_t *rb, buf_t *wb, struct mongo_conn *db, size_t max, size_t *need) {
    if (s->closing) { rb->len = 0; return WS_DONE; }
    ws_frame f;
    long r = ws_frame_parse(rb->p, rb->len, max - s->msg.len, &f, need);   /* M7-F: room left, judged on the header */
    if (r == 0) return WS_MORE;
    if (r < 0) return ws_close(s, wb, (unsigned)-r);
    s->pinged = 0;
    int rc = WS_NEXT;
    if (f.op == 8) {   /* echo the client's status code (or none), then shut down */
        unsigned c = f.len >= 2 ? (unsigned)f.p[0] << 8 | f.p[1] : 0;
        s->closing = 1;
        if (f.len == 1 || (f.len && !close_code_ok(c))) rc = ws_close(s, wb, 1002);
        else if (f.len > 2 && !utf8_valid(f.p + 2, f.len - 2)) rc = ws_close(s, wb, 1007);
        else rc = ws_write(wb, 8, f.p, f.len ? 2 : 0) ? -ENOMEM : WS_DONE;
    } else if (f.op == 9) rc = ws_write(wb, 10, f.p, f.len);
    else if (f.op == 10) {}
    else if ((f.op == 0) == (s->op == 0)) rc = ws_close(s, wb, 1002);   /* stray continuation, or new message mid-fragment */
    else if (f.op && f.fin) rc = ws_message(s, wb, db, f.op, f.p, f.len);
    else if (s->msg.len + f.len > max) rc = ws_close(s, wb, 1009);
    else if ((rc = buf_append(&s->msg, f.p, f.len)) == 0) {
        if (f.op) s->op = f.op;
        if (f.fin) {
            rc = ws_message(s, wb, db, s->op, s->msg.p, s->msg.len);
            s->op = 0;
            s->msg.len = 0;
            if (s->msg.cap > 65536) buf_free(&s->msg);
        } else rc = WS_NEXT;
    }
    if (rc == 0) rc = WS_NEXT;   /* ws_write's 0 */
    size_t used = (size_t)r;
    memmove(rb->p, rb->p + used, rb->len - used);
    rb->len -= used;
    return rc;
}

int ws_idle(ws_conn *s, buf_t *wb) {
    if (s->pinged) return ws_close(s, wb, 1001);
    s->pinged = 1;
    return ws_write(wb, 9, NULL, 0) ? -ENOMEM : WS_NEXT;
}

void ws_free(ws_conn *s) {
    buf_free(&s->msg);
    secure_zero(s, sizeof *s);
}
