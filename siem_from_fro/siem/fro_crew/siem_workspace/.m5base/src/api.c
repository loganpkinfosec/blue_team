/* api.c — REST handlers (login/logout/webhooks/events) and webhook ingest. OWNER: crew-1.
 * Every handler gets its worker's Mongo connection in req->db (may be NULL → 503). Conn is not
 * thread-safe, never shared. No mongo_* call is made inside a find callback. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdatomic.h>
#include "api.h"
#include "auth.h"
#include "bson.h"
#include "http.h"
#include "json.h"
#include "jsonbson.h"
#include "net.h"
#include "token.h"
#include "dbpool.h"
#include "nosql.h"
#include "query.h"
#include "rules.h"
#include "scan.h"
#include <stdio.h>
#include <time.h>

#define NAME_MAX_B   128
#define DESC_MAX_B   1024
#define LIST_MAX     1000
#define EVENTS_DEF   50
#define EVENTS_MAX   500
#define EVENTS_OUT_MAX ((size_t)32 << 20)   /* cap on one GET /api/events response body */
#define LOGIN_BODY_MAX 1024

static _Atomic uint64_t webhook_epoch;   /* D9b: bumped on webhook delete */
static char g_base[256];
static size_t g_base_n;

int api_init(const char *base_url) {
    if (!base_url) return -EINVAL;
    size_t n = strlen(base_url);
    while (n && base_url[n - 1] == '/') n--;
    if (n == 0 || n >= sizeof g_base) return -EINVAL;
    memcpy(g_base, base_url, n);
    g_base[n] = '\0';
    g_base_n = n;
    return 0;
}

/* ------------------------------------------------------------------ helpers */

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int category_ok(str_t s) { return rules_cat_bit(s.p, s.n) != 0; }

/* Strict UTF-8 (no overlongs, no surrogates, <= U+10FFFF). */
static int utf8_valid(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c < 0x80) { i++; continue; }
        size_t len; uint32_t cp;
        if (c >= 0xC2 && c <= 0xDF) { len = 2; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; cp = c & 0x07; }
        else return 0;
        if (n - i < len) return 0;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if ((len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
            return 0;
        i += len;
    }
    return 1;
}

static int has_nul(str_t s) { return s.n && memchr(s.p, 0, s.n) != NULL; }

/* Standard base64 with padding. */
static int b64_append(buf_t *b, const uint8_t *in, size_t n) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int rc = 0;
    for (size_t i = 0; i < n && !rc; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        char q[4] = { T[v >> 18 & 63], T[v >> 12 & 63], i + 1 < n ? T[v >> 6 & 63] : '=', i + 2 < n ? T[v & 63] : '=' };
        rc = buf_append(b, q, 4);
    }
    return rc;
}

static int append_i64(buf_t *b, int64_t v) {
    char t[24];
    int n = snprintf(t, sizeof t, "%lld", (long long)v);
    if (n < 0 || (size_t)n >= sizeof t) return -EINVAL;
    return buf_append(b, t, (size_t)n);
}

static int append_jstr(buf_t *b, str_t s) { return json_write_str(b, s.p, s.n); }

static int send_buf(http_resp *resp, int status, buf_t *b) {
    int rc = resp_json(resp, status, (const char *)b->p, b->len);
    buf_free(b);
    return rc;
}

/* Handler return: <0 only for allocation failure (router turns it into a 500). */
static int bad_request(http_resp *resp, const char *msg) { return resp_error(resp, 400, "bad_request", msg); }
static int not_found(http_resp *resp) { return resp_error(resp, 404, "not_found", "not found"); }

static int db_down(http_resp *resp) { return resp_error(resp, 503, "db_unavailable", "database unavailable"); }

/* Returns 1 when the connection is usable (reconnecting once if it was closed); else fills a 503. */
static int db_ready(const http_req *req, http_resp *resp) {
    mongo_conn *c = req->db;
    if (!c) { db_down(resp); return 0; }
    if (!mongo_is_open(c)) {
        int rc = mongo_reconnect(c);
        if (rc != 0) { siem_log("mongo_reconnect failed: %s", strerror(-rc)); db_down(resp); return 0; }
    }
    return 1;
}

/* Maps a failed mongo_* return to a response. */
static int db_error(const http_req *req, http_resp *resp, const char *op, int rc) {
    siem_log("mongo %s failed: %s (%s)", op, strerror(-rc), mongo_last_error(req->db));
    if (rc == -EPIPE || rc == -ECONNRESET || rc == -ETIMEDOUT || rc == -EPROTO || rc == -ECONNREFUSED || !mongo_is_open(req->db))
        return db_down(resp);
    return resp_error(resp, 500, "internal", "internal error");
}

/* Parses req->body as a JSON object. On failure fills a 400 and returns 0. */
static int parse_object(const http_req *req, http_resp *resp, size_t max_len, json_doc **out) {
    *out = NULL;
    if (req->body_len == 0 || req->body_len > max_len) { bad_request(resp, "invalid body"); return 0; }
    json_doc *d = NULL;
    int rc = json_parse((const char *)req->body, req->body_len, &d);
    if (rc != 0) { bad_request(resp, "invalid JSON"); return 0; }
    if (json_typeof(json_root(d)) != JSON_OBJ) { json_free(d); bad_request(resp, "expected JSON object"); return 0; }
    *out = d;
    return 1;
}

/* ------------------------------------------------------------------ login / logout */

static int h_login(const http_req *req, http_resp *resp) {
    int64_t tnow = now_ms();
    int retry = 0;
    if (!auth_throttle_check(req->peer_ip, tnow, &retry)) {   /* D11: per-IP brute-force throttle, no sleeping */
        char ra[24];
        if (retry < 1) retry = 1;
        (void)snprintf(ra, sizeof ra, "%d", retry);
        if (resp_header(resp, "Retry-After", ra) != 0) return -EIO;
        return resp_error(resp, 429, "too_many_attempts", "too many attempts");
    }
    json_doc *d;
    if (!parse_object(req, resp, LOGIN_BODY_MAX, &d)) return 0;
    const json_val *root = json_root(d);
    str_t key;
    if (json_obj_len(root) != 1 || json_get_str(json_obj_get(root, "key"), &key) != 0 || key.n == 0) {
        json_free(d);
        return bad_request(resp, "expected {\"key\": string}");
    }
    buf_t cookie = { 0 };
    int rc = auth_login(key, &cookie);
    json_free(d);
    if (rc == 0 || rc == -EACCES) auth_throttle_record(req->peer_ip, now_ms(), rc == 0);
    if (rc == 0) rc = buf_append_byte(&cookie, 0);
    if (rc == -EACCES) { buf_free(&cookie); return resp_error(resp, 401, "unauthorized", "invalid key"); }
    if (rc != 0) { secure_zero(cookie.p, cookie.cap); buf_free(&cookie); return -EIO; }
    rc = resp_header(resp, "Set-Cookie", (const char *)cookie.p);
    secure_zero(cookie.p, cookie.cap);
    buf_free(&cookie);
    if (rc != 0) return -EIO;
    resp->status = 204;
    return 0;
}

static int h_logout(const http_req *req, http_resp *resp) {
    (void)req;
    buf_t cookie = { 0 };
    int rc = auth_logout_cookie(&cookie);
    if (rc == 0) rc = buf_append_byte(&cookie, 0);
    if (rc == 0) rc = resp_header(resp, "Set-Cookie", (const char *)cookie.p);
    buf_free(&cookie);
    if (rc != 0) return -EIO;
    resp->status = 204;
    return 0;
}

/* ------------------------------------------------------------------ webhooks */

static int h_webhook_create(const http_req *req, http_resp *resp) {
    json_doc *d;
    if (!parse_object(req, resp, 8192, &d)) return 0;
    const json_val *root = json_root(d);
    str_t name = { "", 0 }, desc = { "", 0 }, cat = { "", 0 };
    int have_name = 0, have_cat = 0, alert = 0;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "name")) { if (json_get_str(m, &name) != 0) goto bad; have_name = 1; }
        else if (str_eq(k, "description")) { if (json_get_str(m, &desc) != 0) goto bad; }
        else if (str_eq(k, "category")) { if (json_get_str(m, &cat) != 0) goto bad; have_cat = 1; }
        else if (str_eq(k, "alert_on_hit")) { if (json_get_bool(m, &alert) != 0) goto bad; }
        else goto bad;
    }
    if (!have_name || !have_cat || name.n < 1 || name.n > NAME_MAX_B || desc.n > DESC_MAX_B || !category_ok(cat) ||
        has_nul(name) || has_nul(desc))
        goto bad;
    if (!db_ready(req, resp)) { json_free(d); return 0; }

    char token[TOKEN_STR_LEN + 8];
    uint8_t oid[12];
    char hex[25];
    int rc = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        if ((rc = token_generate(token, sizeof token)) != 0 || (rc = bson_oid_generate(oid)) != 0) {
            json_free(d);
            return -EIO;
        }
        bson_oid_to_hex(oid, hex);
        bson_t doc;
        bson_init(&doc);
        bson_append_oid(&doc, "_id", oid);
        bson_append_cstr(&doc, "token", token);
        bson_append_utf8(&doc, "name", name.p, name.n);
        bson_append_utf8(&doc, "description", desc.p, desc.n);
        bson_append_utf8(&doc, "category", cat.p, cat.n);
        bson_append_bool(&doc, "alert_on_hit", alert);
        bson_append_datetime(&doc, "created_at", now_ms());
        bson_append_int64(&doc, "hit_count", 0);
        bson_append_null(&doc, "last_hit_at");
        rc = bson_finish(&doc);
        if (rc == 0) rc = mongo_insert_one(req->db, "webhooks", &doc);
        bson_free(&doc);
        if (rc != -EEXIST) break;           /* token collision: regenerate (astronomically unlikely) */
    }
    json_free(d);
    if (rc != 0) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "insert webhook", rc);

    buf_t out = { 0 };
    rc = buf_append_str(&out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&out, hex);
    if (!rc) rc = buf_append_str(&out, "\",\"token\":\"");
    if (!rc) rc = buf_append_str(&out, token);
    if (!rc) rc = buf_append_str(&out, "\",\"url\":\"");
    if (!rc) rc = buf_append(&out, g_base, g_base_n);
    if (!rc) rc = buf_append_str(&out, "/hook/");
    if (!rc) rc = buf_append_str(&out, token);
    if (!rc) rc = buf_append_str(&out, "\"}");
    secure_zero(token, sizeof token);
    if (rc) { buf_free(&out); return rc; }
    return send_buf(resp, 201, &out);
bad:
    json_free(d);
    return bad_request(resp, "invalid webhook definition");
}

typedef struct { buf_t out; int n; int err; } list_ctx;

static int webhook_list_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t name = { "", 0 }, desc = { "", 0 }, cat = { "", 0 }, tok = { "", 0 };
    const uint8_t *oid = NULL;
    int alert = 0;
    int64_t created = 0, hits = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "description")) (void)bson_iter_utf8(&it, &desc);
        else if (!strcmp(it.key, "category")) (void)bson_iter_utf8(&it, &cat);
        else if (!strcmp(it.key, "token")) (void)bson_iter_utf8(&it, &tok);
        else if (!strcmp(it.key, "alert_on_hit")) (void)bson_iter_bool(&it, &alert);
        else if (!strcmp(it.key, "created_at")) (void)bson_iter_datetime(&it, &created);
        else if (!strcmp(it.key, "hit_count")) (void)bson_iter_as_int64(&it, &hits);
    }
    if (r < 0 || !oid) { c->err = -EBADMSG; return 1; }
    char hex[25];
    bson_oid_to_hex(oid, hex);
    int rc = 0;
    if (c->n++) rc = buf_append_byte(&c->out, ',');
    if (!rc) rc = buf_append_str(&c->out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&c->out, hex);
    if (!rc) rc = buf_append_str(&c->out, "\",\"name\":");
    if (!rc) rc = append_jstr(&c->out, name);
    if (!rc) rc = buf_append_str(&c->out, ",\"description\":");
    if (!rc) rc = append_jstr(&c->out, desc);
    if (!rc) rc = buf_append_str(&c->out, ",\"category\":");
    if (!rc) rc = append_jstr(&c->out, cat);
    if (!rc) rc = buf_append_str(&c->out, alert ? ",\"alert_on_hit\":true,\"url\":\"" : ",\"alert_on_hit\":false,\"url\":\"");
    if (!rc) rc = buf_append(&c->out, g_base, g_base_n);
    if (!rc) rc = buf_append_str(&c->out, "/hook/");
    if (!rc) rc = buf_append(&c->out, tok.p, tok.n);   /* token alphabet is URL-safe, no escaping needed */
    if (!rc) rc = buf_append_str(&c->out, "\",\"created_at\":");
    if (!rc) rc = append_i64(&c->out, created);
    if (!rc) rc = buf_append_str(&c->out, ",\"hit_count\":");
    if (!rc) rc = append_i64(&c->out, hits);
    if (!rc) rc = buf_append_byte(&c->out, '}');
    if (rc) { c->err = rc; return 1; }
    return 0;
}

static int h_webhook_list(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    if (!db_ready(req, resp)) return 0;
    bson_t sort;
    bson_init(&sort);
    bson_append_int32(&sort, "created_at", -1);
    int rc = bson_finish(&sort);
    list_ctx c = { { 0 }, 0, 0 };
    if (rc == 0) rc = buf_append_byte(&c.out, '[');
    if (rc == 0) rc = mongo_find(req->db, "webhooks", NULL, &sort, LIST_MAX, webhook_list_cb, &c);
    bson_free(&sort);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0) rc = buf_append_byte(&c.out, ']');
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -ENOMEM || rc == -EBADMSG) return rc == -ENOMEM ? -ENOMEM : resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, "find webhooks", rc);
    }
    return send_buf(resp, 200, &c.out);
}

static int h_webhook_delete(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/webhooks/";
    if (req->query.n || req->path.n <= sizeof P - 1) return not_found(resp);
    uint8_t oid[12];
    if (bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0) return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_delete_one(req->db, "webhooks", &f);
    bson_free(&f);
    if (rc == -ENOENT) { atomic_fetch_add_explicit(&webhook_epoch, 1, memory_order_acq_rel); return not_found(resp); }
    if (rc != 0) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "delete webhook", rc);
    atomic_fetch_add_explicit(&webhook_epoch, 1, memory_order_acq_rel);   /* D9b: invalidate every worker's token cache */
    resp->status = 204;
    return 0;
}

/* ------------------------------------------------------------------ events */

typedef struct { buf_t out; int n; int err; } ev_ctx;

static int event_cb(const uint8_t *doc, size_t len, void *ud) {
    ev_ctx *c = ud;
    bson_iter it;
    str_t cat = { "", 0 }, ip = { "", 0 }, ctype = { "", 0 }, raw = { "", 0 };
    const uint8_t *oid = NULL, *woid = NULL, *bin = NULL;
    size_t binn = 0;
    int64_t recv = 0, size = 0;
    int is_bin = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "webhook_id")) (void)bson_iter_oid(&it, &woid);
        else if (!strcmp(it.key, "category")) (void)bson_iter_utf8(&it, &cat);
        else if (!strcmp(it.key, "src_ip")) (void)bson_iter_utf8(&it, &ip);
        else if (!strcmp(it.key, "content_type")) (void)bson_iter_utf8(&it, &ctype);
        else if (!strcmp(it.key, "received_at")) (void)bson_iter_datetime(&it, &recv);
        else if (!strcmp(it.key, "size")) (void)bson_iter_as_int64(&it, &size);
        else if (!strcmp(it.key, "raw")) (void)bson_iter_utf8(&it, &raw);
        else if (!strcmp(it.key, "raw_bin")) { uint8_t st; if (bson_iter_binary(&it, &st, &bin, &binn) == 0) is_bin = 1; }
    }
    if (r < 0 || !oid || !woid) { c->err = -EBADMSG; return 1; }
    char eh[25], wh[25];
    bson_oid_to_hex(oid, eh);
    bson_oid_to_hex(woid, wh);
    int rc = 0;
    if (c->n++) rc = buf_append_byte(&c->out, ',');
    if (!rc) rc = buf_append_str(&c->out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&c->out, eh);
    if (!rc) rc = buf_append_str(&c->out, "\",\"webhook_id\":\"");
    if (!rc) rc = buf_append_str(&c->out, wh);
    if (!rc) rc = buf_append_str(&c->out, "\",\"category\":");
    if (!rc) rc = append_jstr(&c->out, cat);
    if (!rc) rc = buf_append_str(&c->out, ",\"received_at\":");
    if (!rc) rc = append_i64(&c->out, recv);
    if (!rc) rc = buf_append_str(&c->out, ",\"src_ip\":");
    if (!rc) rc = append_jstr(&c->out, ip);
    if (!rc) rc = buf_append_str(&c->out, ",\"content_type\":");
    if (!rc) rc = append_jstr(&c->out, ctype);
    if (!rc) rc = buf_append_str(&c->out, ",\"size\":");
    if (!rc) rc = append_i64(&c->out, size);
    if (!rc) {
        if (is_bin) {
            rc = buf_append_str(&c->out, ",\"raw_encoding\":\"base64\",\"raw\":\"");
            if (!rc) rc = b64_append(&c->out, bin, binn);
            if (!rc) rc = buf_append_byte(&c->out, '"');
        } else {
            rc = buf_append_str(&c->out, ",\"raw\":");
            if (!rc) rc = append_jstr(&c->out, raw);
        }
    }
    if (!rc) rc = buf_append_byte(&c->out, '}');
    if (rc) { c->err = rc; return 1; }
    if (c->out.len > EVENTS_OUT_MAX) { c->err = 0; return 1; }   /* response size cap: truncate silently at an event boundary */
    return 0;
}

/* query: [webhook=<24hex>] [limit=<1..500>] [all=0|1, only when `all` != NULL]; strict, no decoding needed. 0 ok, -EINVAL bad. */
static int parse_events_query(str_t q, int *have_wh, uint8_t oid[12], int *limit, int *all) {
    *have_wh = 0;
    if (all) *all = 0;
    *limit = EVENTS_DEF;
    int seen_limit = 0;
    size_t i = 0;
    while (i < q.n) {
        size_t e = i;
        while (e < q.n && q.p[e] != '&') e++;
        const char *s = q.p + i;
        size_t n = e - i;
        i = e + 1;
        if (n >= 8 && !memcmp(s, "webhook=", 8)) {
            if (*have_wh || bson_oid_from_hex(s + 8, n - 8, oid) != 0) return -EINVAL;
            *have_wh = 1;
        } else if (all && n == 5 && !memcmp(s, "all=", 4) && (s[4] == '0' || s[4] == '1')) {
            *all = s[4] == '1';
        } else if (n >= 6 && !memcmp(s, "limit=", 6)) {
            if (seen_limit || n - 6 < 1 || n - 6 > 6) return -EINVAL;
            long v = 0;
            for (size_t k = 6; k < n; k++) {
                if (s[k] < '0' || s[k] > '9') return -EINVAL;
                v = v * 10 + (s[k] - '0');
            }
            if (v < 1) return -EINVAL;
            *limit = v > EVENTS_MAX ? EVENTS_MAX : (int)v;
            seen_limit = 1;
        } else return -EINVAL;
    }
    return 0;
}

static int h_events(const http_req *req, http_resp *resp) {
    int have_wh, limit;
    uint8_t oid[12];
    if (parse_events_query(req->query, &have_wh, oid, &limit, NULL) != 0) return bad_request(resp, "invalid query");
    if (!db_ready(req, resp)) return 0;
    bson_t filter, sort;
    bson_init(&filter);
    bson_init(&sort);
    if (have_wh) bson_append_oid(&filter, "webhook_id", oid);
    bson_append_int32(&sort, "received_at", -1);
    int rc = bson_finish(&filter);
    if (rc == 0) rc = bson_finish(&sort);
    ev_ctx c = { { 0 }, 0, 0 };
    if (rc == 0) rc = buf_append_str(&c.out, "{\"events\":[");
    if (rc == 0) rc = mongo_find(req->db, "events", have_wh ? &filter : NULL, &sort, limit, event_cb, &c);
    bson_free(&filter);
    bson_free(&sort);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0) rc = buf_append_str(&c.out, "]}");
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -ENOMEM) return -ENOMEM;
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, "find events", rc);
    }
    return send_buf(resp, 200, &c.out);
}

/* One /api/events item plus the stored body / body_error / body_skipped_keys, rendered by bson_to_json. */
static int event_full_cb(const uint8_t *doc, size_t len, void *ud) {
    ev_ctx *c = ud;
    if (event_cb(doc, len, ud) || c->err) return 1;
    buf_t t = { 0 };
    bson_iter it;
    int r = 0, rc = buf_append(&t, "\0\0\0\0", 4);
    if (rc == 0 && bson_iter_init(&it, doc, len) != 0) rc = -EBADMSG;
    while (rc == 0 && (r = bson_iter_next(&it)) > 0)   /* copy those raw elements (type, key, value) into a mini doc */
        if (!strcmp(it.key, "body") || !strcmp(it.key, "body_error") || !strcmp(it.key, "body_skipped_keys"))
            rc = buf_append(&t, it.key - 1, (size_t)(it.val + it.val_len - (const uint8_t *)(it.key - 1)));
    if (rc == 0 && r < 0) rc = -EBADMSG;
    if (rc == 0 && t.len > 4) {
        rc = buf_append_byte(&t, 0);
        if (rc == 0 && t.len > INT32_MAX) rc = -EBADMSG;
        if (rc == 0) {
            uint32_t n = (uint32_t)t.len;
            t.p[0] = (uint8_t)n; t.p[1] = (uint8_t)(n >> 8); t.p[2] = (uint8_t)(n >> 16); t.p[3] = (uint8_t)(n >> 24);
            size_t pos = --c->out.len;                     /* drop the item's '}'; the mini doc's '{' becomes ',' */
            rc = bson_to_json(&c->out, t.p, t.len);
            if (rc == 0) c->out.p[pos] = ',';
        }
    }
    buf_free(&t);
    if (rc) c->err = rc;
    return 1;
}

static int h_event_get(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/events/";
    uint8_t oid[12];
    if (req->query.n || bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0)
        return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    ev_ctx c = { { 0 }, 0, 0 };
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_find(req->db, "events", &f, NULL, 1, event_full_cb, &c);
    bson_free(&f);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0 && c.n == 0) { buf_free(&c.out); return not_found(resp); }
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -ENOMEM) return -ENOMEM;
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, "find event", rc);
    }
    return send_buf(resp, 200, &c.out);
}

/* ------------------------------------------------------------------ ingest */

typedef struct { int found; uint8_t oid[12]; int alert; char cat[24]; size_t cat_n; } wh_lookup;

static int wh_lookup_cb(const uint8_t *doc, size_t len, void *ud) {
    wh_lookup *w = ud;
    bson_iter it;
    if (bson_iter_init(&it, doc, len) != 0) return 1;
    int r;
    int have_oid = 0;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) {
            const uint8_t *o;
            if (bson_iter_oid(&it, &o) == 0) { memcpy(w->oid, o, 12); have_oid = 1; }
        } else if (!strcmp(it.key, "alert_on_hit")) (void)bson_iter_bool(&it, &w->alert);
        else if (!strcmp(it.key, "category")) {
            str_t cs;
            if (bson_iter_utf8(&it, &cs) == 0 && cs.n < sizeof w->cat) { memcpy(w->cat, cs.p, cs.n); w->cat_n = cs.n; }
        }
    }
    if (r == 0 && have_oid) w->found = 1;
    return 1;
}

static int is_json_ct(str_t ct) {
    /* "application/json[;...]" or "<type>/<x>+json[;...]", case-insensitive. */
    size_t n = 0;
    while (n < ct.n && ct.p[n] != ';' && ct.p[n] != ' ') n++;
    static const char aj[] = "application/json";
    if (n == sizeof aj - 1 && strncasecmp(ct.p, aj, n) == 0) return 1;
    return n > 5 && strncasecmp(ct.p + n - 5, "+json", 5) == 0;
}

/* Builds the event document. with_body: try to include the parsed JSON copy. */
static int build_event(bson_t *d, const http_req *req, const uint8_t woid[12], const uint8_t eoid[12],
                       const char *token, const char *category, size_t cat_n, int64_t ts, const json_val *body_root,
                       const char *body_error) {
    bson_init(d);
    bson_append_oid(d, "_id", eoid);
    bson_append_oid(d, "webhook_id", woid);
    bson_append_cstr(d, "token", token);
    bson_append_utf8(d, "category", category, cat_n);
    bson_append_datetime(d, "received_at", ts);
    bson_append_cstr(d, "src_ip", req->peer_ip);
    if (req->content_type.n && utf8_valid((const uint8_t *)req->content_type.p, req->content_type.n) && !has_nul(req->content_type))
        bson_append_utf8(d, "content_type", req->content_type.p, req->content_type.n);
    else bson_append_cstr(d, "content_type", "");
    bson_append_int64(d, "size", (int64_t)req->body_len);
    if (utf8_valid(req->body, req->body_len)) bson_append_utf8(d, "raw", (const char *)req->body, req->body_len);
    else bson_append_binary(d, "raw_bin", 0, req->body, req->body_len);
    if (body_root) {
        size_t skipped = 0;
        int rc = json_to_bson_append(d, "body", body_root, &skipped);
        if (rc != 0) { bson_free(d); return rc; }
        if (skipped) bson_append_int32(d, "body_skipped_keys", skipped > INT32_MAX ? INT32_MAX : (int32_t)skipped);
    }
    if (body_error) bson_append_cstr(d, "body_error", body_error);
    int rc = bson_finish(d);
    if (rc != 0) bson_free(d);
    return rc;
}


/* ---- D9b token cache + D13 hit counters: per worker thread, no locking, no per-hit malloc ---- */
#define TC_SLOTS 1024
#define TC_PROBE 8
#define HC_SLOTS 256
typedef struct { char tok[TOKEN_STR_LEN]; uint8_t used, alert; uint8_t oid[12]; uint8_t cat_n; char cat[24]; uint64_t epoch; } tc_ent;
typedef struct { uint8_t used; uint8_t oid[12]; int64_t pending; int64_t last_ts; } hc_ent;
static _Thread_local tc_ent t_cache[TC_SLOTS];
static _Thread_local hc_ent t_hits[HC_SLOTS];
static _Thread_local int64_t t_last_flush;
static _Thread_local int t_hits_pending;

static inline unsigned tc_hash(const char *t) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < TOKEN_STR_LEN; i++) h = (h ^ (uint8_t)t[i]) * 16777619u;
    return h & (TC_SLOTS - 1);
}
static inline tc_ent *tc_lookup(const char *tok, uint64_t epoch) {
    unsigned h = tc_hash(tok);
    for (unsigned i = 0; i < TC_PROBE; i++) {
        tc_ent *e = &t_cache[(h + i) & (TC_SLOTS - 1)];
        if (e->used && e->epoch == epoch && memcmp(e->tok, tok, TOKEN_STR_LEN) == 0) return e;
    }
    return NULL;
}
static void tc_insert(const char *tok, const wh_lookup *w, uint64_t epoch) {
    unsigned h = tc_hash(tok);
    tc_ent *v = &t_cache[h];
    for (unsigned i = 0; i < TC_PROBE; i++) {
        tc_ent *e = &t_cache[(h + i) & (TC_SLOTS - 1)];
        if (!e->used || e->epoch != epoch || memcmp(e->tok, tok, TOKEN_STR_LEN) == 0) { v = e; break; }
    }
    secure_zero(v, sizeof *v);   /* wipe whatever token it held */
    memcpy(v->tok, tok, TOKEN_STR_LEN);
    memcpy(v->oid, w->oid, 12);
    v->alert = w->alert ? 1 : 0;
    v->cat_n = (uint8_t)(w->cat_n < sizeof v->cat ? w->cat_n : sizeof v->cat);
    memcpy(v->cat, w->cat, v->cat_n);
    v->epoch = epoch;
    v->used = 1;
}

static int hc_flush(mongo_conn *db, int final);
static void hc_add(mongo_conn *db, const uint8_t oid[12], int64_t ts) {
    for (int pass = 0; pass < 2; pass++) {
        hc_ent *free_e = NULL;
        for (int i = 0; i < HC_SLOTS; i++) {
            hc_ent *e = &t_hits[i];
            if (e->used && memcmp(e->oid, oid, 12) == 0) { e->pending++; e->last_ts = ts; t_hits_pending = 1; return; }
            if (!e->used && !free_e) free_e = e;
        }
        if (free_e) {
            free_e->used = 1; memcpy(free_e->oid, oid, 12); free_e->pending = 1; free_e->last_ts = ts;
            t_hits_pending = 1;
            return;
        }
        if (pass == 0) (void)hc_flush(db, 0);   /* table full: flush now to make room */
    }
}

static int hc_flush(mongo_conn *db, int final) {
    (void)final;
    if (!db) return -EPIPE;
    int left = 0;
    for (int i = 0; i < HC_SLOTS; i++) {
        hc_ent *e = &t_hits[i];
        if (!e->used) continue;
        bson_t flt, upd;
        bson_init(&flt);
        bson_init(&upd);
        bson_append_oid(&flt, "_id", e->oid);
        bson_append_doc_begin(&upd, "$inc");
        bson_append_int64(&upd, "hit_count", e->pending);
        bson_append_doc_end(&upd);
        bson_append_doc_begin(&upd, "$set");
        bson_append_datetime(&upd, "last_hit_at", e->last_ts);
        bson_append_doc_end(&upd);
        int r1 = bson_finish(&flt), r2 = bson_finish(&upd), rc = -EIO;
        if (r1 == 0 && r2 == 0) rc = mongo_update_one(db, "webhooks", &flt, &upd);
        bson_free(&flt);
        bson_free(&upd);
        if (rc == 0 || rc == -ENOENT) memset(e, 0, sizeof *e);   /* ENOENT: webhook deleted, drop */
        else { siem_log("mongo update webhook counters failed: %s", strerror(-rc)); left = 1; if (rc == -EPIPE) break; }
    }
    t_hits_pending = left;
    return left ? -EIO : 0;
}

void api_worker_tick(void *db, int final) {
    if (!t_hits_pending) return;
    int64_t t = now_ms();
    if (!final && t - t_last_flush < 1000) return;
    t_last_flush = t;
    (void)hc_flush((mongo_conn *)db, final);
}

static int h_hook(const http_req *req, http_resp *resp) {
    static const char P[] = "/hook/";
    str_t tok = { "", 0 };
    if (req->path.n >= sizeof P - 1) { tok.p = req->path.p + sizeof P - 1; tok.n = req->path.n - (sizeof P - 1); }
    /* Malformed and unknown tokens get the identical 404 (no oracle); malformed ones never hit the DB. */
    if (!token_validate(tok)) return not_found(resp);
    if (!db_ready(req, resp)) return 0;

    char token[TOKEN_STR_LEN + 1];
    memcpy(token, tok.p, TOKEN_STR_LEN);
    token[TOKEN_STR_LEN] = '\0';

    wh_lookup w;
    memset(&w, 0, sizeof w);
    /* Read the epoch BEFORE the find: a delete that lands in between bumps it, so the entry we fill is stale-on-arrival. */
    uint64_t epoch = atomic_load_explicit(&webhook_epoch, memory_order_acquire);
    tc_ent *ce = tc_lookup(token, epoch);
    if (ce) {
        memcpy(w.oid, ce->oid, 12); w.alert = ce->alert; w.cat_n = ce->cat_n; memcpy(w.cat, ce->cat, ce->cat_n); w.found = 1;
    } else {
        bson_t f;
        bson_init(&f);
        bson_append_cstr(&f, "token", token);
        int rc0 = bson_finish(&f);
        if (rc0 == 0) rc0 = mongo_find(req->db, "webhooks", &f, NULL, 1, wh_lookup_cb, &w);
        bson_free(&f);
        if (rc0 != 0) { secure_zero(token, sizeof token); return rc0 == -ENOMEM ? -ENOMEM : db_error(req, resp, "find webhook", rc0); }
        if (!w.found) { secure_zero(token, sizeof token); return not_found(resp); }   /* misses are never cached */
        tc_insert(token, &w, epoch);
    }
    int rc = 0;

    /* Optional parsed copy for JSON payloads. */
    json_doc *jd = NULL;
    const json_val *jroot = NULL;
    const char *body_err = NULL;   /* PLAN.md ingest rule: never reject, record why `body` is absent */
    if (req->body_len && is_json_ct(req->content_type)) {
        if (json_parse((const char *)req->body, req->body_len, &jd) != 0) {
            jd = NULL;
            body_err = "invalid_json";
        } else {
            json_type t = json_typeof(json_root(jd));
            if (t == JSON_OBJ || t == JSON_ARR) jroot = json_root(jd);
            else body_err = "json_not_object_or_array";
        }
    }

    uint8_t eoid[12];
    if ((rc = bson_oid_generate(eoid)) != 0) { json_free(jd); return -EIO; }
    int64_t ts = now_ms();
    bson_t ev;
    rc = build_event(&ev, req, w.oid, eoid, token, w.cat, w.cat_n, ts, jroot, body_err);
    if (rc != 0 && rc != -ENOMEM && jroot) rc = build_event(&ev, req, w.oid, eoid, token, w.cat, w.cat_n, ts, NULL, "conversion_failed");  /* no body copy: raw still stored */
    json_free(jd);
    if (rc != 0) { secure_zero(token, sizeof token); return rc == -ENOMEM ? -ENOMEM : resp_error(resp, 500, "internal", "internal error"); }
    rc = mongo_insert_one(req->db, "events", &ev);
    bson_free(&ev);
    if (rc != 0) { secure_zero(token, sizeof token); return db_error(req, resp, "insert event", rc); }

    /* D13: counters are aggregated per worker and flushed by api_worker_tick (best-effort, <=1 s lag). */
    hc_add(req->db, w.oid, ts);
    secure_zero(token, sizeof token);

    char eh[25];
    bson_oid_to_hex(eoid, eh);
    scan_submit(eoid, w.oid, w.cat, w.cat_n, w.alert, req->body, req->body_len);
    char out[96];
    int n = snprintf(out, sizeof out, "{\"status\":\"accepted\",\"id\":\"%s\"}", eh);
    if (n < 0 || (size_t)n >= sizeof out) return -EIO;
    return resp_json(resp, 202, out, (size_t)n);
}

/* ------------------------------------------------------------------ rules / alerts / search (M3) */

#define PATTERN_MAX_B 4096
#define SEARCH_SCAN_MAX 200000
#define SEARCH_BODY_MAX 16384

/* Validates a JSON array of category names (<= 5, known). 0 ok, -EINVAL. */
static int cats_from_json(const json_val *a, str_t out[5], int *n) {
    size_t len = json_arr_len(a);
    if (json_typeof(a) != JSON_ARR || len > 5) return -EINVAL;
    for (size_t i = 0; i < len; i++)
        if (json_get_str(json_arr_at(a, i), &out[i]) != 0 || !category_ok(out[i])) return -EINVAL;
    *n = (int)len;
    return 0;
}

/* Appends "<key>": [ cats... ] to d. */
static void append_cats(bson_t *d, const char *key, const str_t *c, int n) {
    bson_append_array_begin(d, key);
    for (int i = 0; i < n; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_utf8(d, k, c[i].p, c[i].n); }
    bson_append_array_end(d);
}

static int h_rule_create(const http_req *req, http_resp *resp) {
    json_doc *d;
    if (!parse_object(req, resp, 16384, &d)) return 0;
    const json_val *root = json_root(d);
    str_t name = { "", 0 }, mode = { "", 0 }, pat = { "", 0 }, cats[5];
    int have_name = 0, have_mode = 0, have_pat = 0, ncats = 0, enabled = 1;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "name")) { if (json_get_str(m, &name) != 0) goto bad; have_name = 1; }
        else if (str_eq(k, "mode")) { if (json_get_str(m, &mode) != 0) goto bad; have_mode = 1; }
        else if (str_eq(k, "pattern")) { if (json_get_str(m, &pat) != 0) goto bad; have_pat = 1; }
        else if (str_eq(k, "categories")) { if (cats_from_json(m, cats, &ncats) != 0) goto bad; }
        else if (str_eq(k, "enabled")) { if (json_get_bool(m, &enabled) != 0) goto bad; }
        else goto bad;
    }
    if (!have_name || !have_mode || !have_pat || name.n < 1 || name.n > NAME_MAX_B || has_nul(name) ||
        !(str_eq(mode, "simple") || str_eq(mode, "hex") || str_eq(mode, "nosql")) || pat.n < 1 || pat.n > PATTERN_MAX_B || has_nul(pat))
        goto bad;
    char err[160] = "";
    if (!str_eq(mode, "nosql")) {
        ac_rule ar;
        if (rules_compile(str_eq(mode, "hex"), pat.p, pat.n, &ar, err, sizeof err) != 0) { json_free(d); return bad_request(resp, err); }
        ac_rule_free(&ar);
    } else {
        bson_t f;
        if (nosql_filter_build(pat.p, pat.n, &f, err, sizeof err) != 0) { json_free(d); return bad_request(resp, err); }
        bson_free(&f);
    }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    uint8_t oid[12];
    char hex[25];
    int rc = bson_oid_generate(oid);
    if (rc != 0) { json_free(d); return -EIO; }
    bson_oid_to_hex(oid, hex);
    bson_t doc;
    bson_init(&doc);
    bson_append_oid(&doc, "_id", oid);
    bson_append_utf8(&doc, "name", name.p, name.n);
    bson_append_utf8(&doc, "mode", mode.p, mode.n);
    bson_append_utf8(&doc, "pattern", pat.p, pat.n);
    append_cats(&doc, "categories", cats, ncats);
    bson_append_bool(&doc, "enabled", enabled);
    bson_append_datetime(&doc, "created_at", now_ms());
    rc = bson_finish(&doc);
    if (rc == 0) rc = mongo_insert_one(req->db, "rules", &doc);
    bson_free(&doc);
    json_free(d);
    if (rc != 0) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "insert rule", rc);
    (void)rules_rebuild(req->db);   /* failure is logged; the old snapshot stays live */
    char out[64];
    int n = snprintf(out, sizeof out, "{\"id\":\"%s\"}", hex);
    return resp_json(resp, 201, out, (size_t)n);
bad:
    json_free(d);
    return bad_request(resp, "invalid rule definition");
}

static int rule_list_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t name = { "", 0 }, mode = { "", 0 }, pat = { "", 0 };
    const uint8_t *oid = NULL, *cats = NULL;
    size_t catn = 0;
    int64_t created = 0;
    int enabled = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "pattern")) (void)bson_iter_utf8(&it, &pat);
        else if (!strcmp(it.key, "categories")) (void)bson_iter_doc(&it, &cats, &catn);
        else if (!strcmp(it.key, "enabled")) (void)bson_iter_bool(&it, &enabled);
        else if (!strcmp(it.key, "created_at")) (void)bson_iter_datetime(&it, &created);
    }
    if (r < 0 || !oid) { c->err = -EBADMSG; return 1; }
    char hex[25];
    bson_oid_to_hex(oid, hex);
    int rc = 0;
    if (c->n++) rc = buf_append_byte(&c->out, ',');
    if (!rc) rc = buf_append_str(&c->out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&c->out, hex);
    if (!rc) rc = buf_append_str(&c->out, "\",\"name\":");
    if (!rc) rc = append_jstr(&c->out, name);
    if (!rc) rc = buf_append_str(&c->out, ",\"mode\":");
    if (!rc) rc = append_jstr(&c->out, mode);
    if (!rc) rc = buf_append_str(&c->out, ",\"pattern\":");
    if (!rc) rc = append_jstr(&c->out, pat);
    if (!rc) rc = buf_append_str(&c->out, ",\"categories\":[");
    bson_iter ci;
    int first = 1;
    if (!rc && cats && bson_iter_init(&ci, cats, catn) == 0) {
        while (!rc && bson_iter_next(&ci) > 0) {
            str_t cs;
            if (bson_iter_utf8(&ci, &cs) != 0) continue;
            if (!first) rc = buf_append_byte(&c->out, ',');
            first = 0;
            if (!rc) rc = append_jstr(&c->out, cs);
        }
    }
    if (!rc) rc = buf_append_str(&c->out, enabled ? "],\"enabled\":true,\"created_at\":" : "],\"enabled\":false,\"created_at\":");
    if (!rc) rc = append_i64(&c->out, created);
    if (!rc) rc = buf_append_byte(&c->out, '}');
    if (rc) { c->err = rc; return 1; }
    return 0;
}

/* Shared tail of the list endpoints: runs find, wraps the array, answers. */
static int send_list(const http_req *req, http_resp *resp, const char *coll, const bson_t *filter, const bson_t *sort,
                     int limit, mongo_doc_cb cb, const char *head, const char *tail) {
    list_ctx c = { { 0 }, 0, 0 };
    int rc = buf_append_str(&c.out, head);
    if (rc == 0) rc = mongo_find(req->db, coll, filter, sort, limit, cb, &c);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0) rc = buf_append_str(&c.out, tail);
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -ENOMEM) return -ENOMEM;
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, coll, rc);
    }
    return send_buf(resp, 200, &c.out);
}

static int h_rule_list(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    if (!db_ready(req, resp)) return 0;
    bson_t sort;
    bson_init(&sort);
    bson_append_int32(&sort, "created_at", -1);
    int rc = bson_finish(&sort);
    if (rc == 0) rc = send_list(req, resp, "rules", NULL, &sort, LIST_MAX, rule_list_cb, "[", "]");
    bson_free(&sort);
    return rc;
}

static int h_rule_delete(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/rules/";
    if (req->query.n || req->path.n <= sizeof P - 1) return not_found(resp);
    uint8_t oid[12];
    if (bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0) return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_delete_one(req->db, "rules", &f);
    bson_free(&f);
    if (rc == -ENOENT) return not_found(resp);
    if (rc != 0) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "delete rule", rc);
    (void)rules_rebuild(req->db);
    resp->status = 204;
    return 0;
}

/* alert documents → JSON (same field names as stored, ids as hex). */
static int alert_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t rname = { "", 0 }, mode = { "", 0 }, cat = { "", 0 };
    const uint8_t *oid = NULL, *rid = NULL, *eid = NULL, *wid = NULL;
    int64_t at = 0;
    int notify = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "rule_id")) (void)bson_iter_oid(&it, &rid);
        else if (!strcmp(it.key, "event_id")) (void)bson_iter_oid(&it, &eid);
        else if (!strcmp(it.key, "webhook_id")) (void)bson_iter_oid(&it, &wid);
        else if (!strcmp(it.key, "rule_name")) (void)bson_iter_utf8(&it, &rname);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "category")) (void)bson_iter_utf8(&it, &cat);
        else if (!strcmp(it.key, "matched_at")) (void)bson_iter_datetime(&it, &at);
        else if (!strcmp(it.key, "notify")) (void)bson_iter_bool(&it, &notify);
    }
    if (r < 0 || !oid || !rid || !eid || !wid) { c->err = -EBADMSG; return 1; }
    char ah[25], rh[25], eh[25], wh[25];
    bson_oid_to_hex(oid, ah); bson_oid_to_hex(rid, rh); bson_oid_to_hex(eid, eh); bson_oid_to_hex(wid, wh);
    int rc = 0;
    if (c->n++) rc = buf_append_byte(&c->out, ',');
    if (!rc) rc = buf_append_str(&c->out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&c->out, ah);
    if (!rc) rc = buf_append_str(&c->out, "\",\"rule_id\":\"");
    if (!rc) rc = buf_append_str(&c->out, rh);
    if (!rc) rc = buf_append_str(&c->out, "\",\"rule_name\":");
    if (!rc) rc = append_jstr(&c->out, rname);
    if (!rc) rc = buf_append_str(&c->out, ",\"mode\":");
    if (!rc) rc = append_jstr(&c->out, mode);
    if (!rc) rc = buf_append_str(&c->out, ",\"event_id\":\"");
    if (!rc) rc = buf_append_str(&c->out, eh);
    if (!rc) rc = buf_append_str(&c->out, "\",\"webhook_id\":\"");
    if (!rc) rc = buf_append_str(&c->out, wh);
    if (!rc) rc = buf_append_str(&c->out, "\",\"category\":");
    if (!rc) rc = append_jstr(&c->out, cat);
    if (!rc) rc = buf_append_str(&c->out, ",\"matched_at\":");
    if (!rc) rc = append_i64(&c->out, at);
    if (!rc) rc = buf_append_str(&c->out, notify ? ",\"notify\":true}" : ",\"notify\":false}");
    if (rc) { c->err = rc; return 1; }
    return 0;
}

static int h_alerts(const http_req *req, http_resp *resp) {
    int have_wh, limit, all;
    uint8_t oid[12];
    if (parse_events_query(req->query, &have_wh, oid, &limit, &all) != 0) return bad_request(resp, "invalid query");
    if (!db_ready(req, resp)) return 0;
    bson_t filter, sort;
    bson_init(&filter);
    bson_init(&sort);
    if (!all) bson_append_bool(&filter, "notify", 1);
    if (have_wh) bson_append_oid(&filter, "webhook_id", oid);
    bson_append_int32(&sort, "matched_at", -1);
    int rc = bson_finish(&filter);
    if (rc == 0) rc = bson_finish(&sort);
    if (rc == 0) rc = send_list(req, resp, "alerts", &filter, &sort, limit, alert_cb, "{\"alerts\":[", "]}");
    bson_free(&filter);
    bson_free(&sort);
    return rc;
}

typedef struct {
    ev_ctx ev;
    const sq_query *q;
    const ac_automaton *a;
    ac_scratch *sc;
    uint64_t bits;
    int limit, truncated;
    long scanned;
} srch_ctx;

static int srch_hit(int idx, size_t start, void *ud) {
    (void)start;
    ((srch_ctx *)ud)->bits |= 1ull << idx;
    return 0;
}

/* Scans the event's raw bytes with the query automaton; emits the event if sq_eval says so. No mongo calls here. */
static int srch_cb(const uint8_t *doc, size_t len, void *ud) {
    srch_ctx *s = ud;
    bson_iter it;
    const uint8_t *p = (const uint8_t *)"";
    size_t n = 0;
    str_t str;
    uint8_t st;
    if (bson_find(doc, len, "raw", &it) == 1 && bson_iter_utf8(&it, &str) == 0) { p = (const uint8_t *)str.p; n = str.n; }
    else if (bson_find(doc, len, "raw_bin", &it) == 1) (void)bson_iter_binary(&it, &st, &p, &n);
    s->scanned++;
    s->bits = 0;
    if (n && ac_scan(s->a, s->sc, p, n, srch_hit, s) < 0) { s->ev.err = -EIO; return 1; }
    if (sq_eval(s->q, s->bits)) {
        if (event_cb(doc, len, &s->ev)) { if (!s->ev.err) s->truncated = 1; return 1; }
        if (s->ev.n >= s->limit) { s->truncated = 1; return 1; }
    }
    if (s->scanned >= SEARCH_SCAN_MAX) { s->truncated = 1; return 1; }
    return 0;
}

#define SEARCH_WH_MAX 100
typedef struct {
    str_t mode, q, cats[5];
    int ncats, nwh, limit;
    int64_t from, to;
    uint8_t wh[SEARCH_WH_MAX][12];
} search_req;

static int ms_from_json(const json_val *v, int64_t *out) {
    double x;
    if (json_get_num(v, &x) != 0 || x < 0 || x > 4e15) return -EINVAL;
    *out = (int64_t)x;
    return 0;
}

/* 0 ok, -EINVAL. Strings point into the JSON doc, which must outlive sr. */
static int search_parse(const json_val *root, search_req *r) {
    memset(&r->mode, 0, sizeof r->mode);
    memset(&r->q, 0, sizeof r->q);
    r->ncats = r->nwh = 0;
    r->limit = EVENTS_DEF;
    r->from = r->to = -1;
    int have_mode = 0, have_q = 0;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        double x;
        if (str_eq(k, "mode")) { if (json_get_str(m, &r->mode) != 0) return -EINVAL; have_mode = 1; }
        else if (str_eq(k, "q")) { if (json_get_str(m, &r->q) != 0) return -EINVAL; have_q = 1; }
        else if (str_eq(k, "categories")) { if (cats_from_json(m, r->cats, &r->ncats) != 0) return -EINVAL; }
        else if (str_eq(k, "webhooks")) {
            size_t len = json_arr_len(m);
            if (json_typeof(m) != JSON_ARR || len > SEARCH_WH_MAX) return -EINVAL;
            for (size_t j = 0; j < len; j++) {
                str_t h;
                if (json_get_str(json_arr_at(m, j), &h) != 0 || bson_oid_from_hex(h.p, h.n, r->wh[j]) != 0) return -EINVAL;
            }
            r->nwh = (int)len;
        }
        else if (str_eq(k, "from")) { if (ms_from_json(m, &r->from) != 0) return -EINVAL; }
        else if (str_eq(k, "to")) { if (ms_from_json(m, &r->to) != 0) return -EINVAL; }
        else if (str_eq(k, "limit")) {
            if (json_get_num(m, &x) != 0 || x < 1) return -EINVAL;
            r->limit = x > EVENTS_MAX ? EVENTS_MAX : (int)x;
        }
        else return -EINVAL;
    }
    if (!have_mode || !have_q || !(str_eq(r->mode, "simple") || str_eq(r->mode, "nosql"))) return -EINVAL;
    return (r->q.n < 1 || r->q.n > PATTERN_MAX_B || has_nul(r->q)) ? -EINVAL : 0;
}

/* Prefilter: category $in, webhook_id $in, received_at range. Always a valid (possibly empty) doc. */
static int build_prefilter(bson_t *f, const search_req *r) {
    bson_init(f);
    if (r->ncats) {
        bson_append_doc_begin(f, "category");
        append_cats(f, "$in", r->cats, r->ncats);
        bson_append_doc_end(f);
    }
    if (r->nwh) {
        bson_append_doc_begin(f, "webhook_id");
        bson_append_array_begin(f, "$in");
        for (int i = 0; i < r->nwh; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_oid(f, k, r->wh[i]); }
        bson_append_array_end(f);
        bson_append_doc_end(f);
    }
    if (r->from >= 0 || r->to >= 0) {
        bson_append_doc_begin(f, "received_at");
        if (r->from >= 0) bson_append_datetime(f, "$gte", r->from);
        if (r->to >= 0) bson_append_datetime(f, "$lte", r->to);
        bson_append_doc_end(f);
    }
    return bson_finish(f);
}

/* Runs the query; fills s->ev.out and the counters. 0 ok, <0 errno/alloc; db failures answer `resp` and return 1. */
static int search_run(const http_req *req, http_resp *resp, const search_req *r, const sq_query *sq, const bson_t *user,
                      srch_ctx *s) {
    bson_t pre, sort, proj, filt = { 0 };
    ac_automaton *a = NULL;
    mongo_conn *pc = NULL;
    int rc = build_prefilter(&pre, r);
    bson_init(&sort);
    bson_init(&proj);
    bson_append_int32(&sort, "received_at", -1);
    bson_append_int32(&proj, "body", 0);
    bson_append_int32(&proj, "token", 0);
    if (rc == 0) rc = bson_finish(&sort);
    if (rc == 0) rc = bson_finish(&proj);
    if (rc == 0) rc = buf_append_str(&s->ev.out, "{\"events\":[");
    if (rc == 0 && sq) {
        if (!db_ready(req, resp)) rc = 1;
        else {
            rc = ac_build(sq_terms(sq), sq_nterms(sq), &a);
            if (rc == 0) rc = ac_scratch_new(a, &s->sc);
            s->a = a;
            if (rc == 0) rc = mongo_find_ex(req->db, "events", &pre, &sort, &proj, 0, 0, srch_cb, s);
            if (rc != 0 && rc != -ENOMEM) { db_error(req, resp, "search", rc); rc = 1; }
        }
    } else if (rc == 0) {
        bson_init(&filt);
        bson_append_array_begin(&filt, "$and");
        bson_append_raw_doc(&filt, "0", 3, bson_data(&pre), bson_len(&pre));
        bson_append_raw_doc(&filt, "1", 3, bson_data(user), bson_len(user));
        bson_append_array_end(&filt);
        rc = bson_finish(&filt);
        if (rc == 0 && !(pc = dbpool_get(2000))) { db_down(resp); rc = 1; }
        if (rc == 0) {
            rc = mongo_find_ex(pc, "events", &filt, &sort, &proj, r->limit, 5000, event_cb, &s->ev);
            if (rc != 0 && rc != -ENOMEM) {
                siem_log("nosql search failed: %s (%s)", strerror(-rc), mongo_last_error(pc));
                if (rc == -ETIMEDOUT || !mongo_is_open(pc)) db_down(resp);
                else resp_error(resp, 500, "internal", "search failed");
                rc = 1;
            }
            s->scanned = s->ev.n;
            s->truncated = s->ev.n >= r->limit;
        }
    }
    if (pc) dbpool_put(pc, !mongo_is_open(pc));
    ac_free(a);
    bson_free(&pre); bson_free(&filt); bson_free(&sort); bson_free(&proj);
    if (rc == 0 && s->ev.err) { resp_error(resp, 500, "internal", "internal error"); rc = 1; }
    return rc;
}

static int h_search(const http_req *req, http_resp *resp) {
    json_doc *d;
    if (!parse_object(req, resp, SEARCH_BODY_MAX, &d)) return 0;
    search_req *r = malloc(sizeof *r);
    if (!r) { json_free(d); return -ENOMEM; }
    sq_query *sq = NULL;
    bson_t user = { 0 };
    char err[160] = "invalid search";
    int simple = 0, rc = search_parse(json_root(d), r);
    if (rc == 0) {
        simple = str_eq(r->mode, "simple");
        rc = simple ? sq_parse(r->q.p, r->q.n, &sq, err, sizeof err) : nosql_filter_build(r->q.p, r->q.n, &user, err, sizeof err);
    }
    json_free(d);
    if (rc != 0) { free(r); return bad_request(resp, err); }
    srch_ctx s = { .q = sq, .limit = r->limit };
    rc = search_run(req, resp, r, sq, &user, &s);
    if (rc == 0) {
        char tail[64];
        int n = snprintf(tail, sizeof tail, "],\"scanned\":%ld,\"truncated\":%s}", s.scanned, s.truncated ? "true" : "false");
        rc = buf_append(&s.ev.out, tail, (size_t)n);
    }
    ac_scratch_free(s.sc);
    sq_free(sq);
    bson_free(&user);
    free(r);
    if (rc != 0) { buf_free(&s.ev.out); return rc < 0 ? rc : 0; }   /* rc 1: resp already filled */
    return send_buf(resp, 200, &s.ev.out);
}

/* ------------------------------------------------------------------ wiring */

int api_ensure_indexes(mongo_conn *c) {
    struct { const char *coll, *name, *k1, *k2; int d2, unique; } specs[] = {
        { "webhooks", "token_unique", "token", NULL, 0, 1 },
        { "events", "webhook_received", "webhook_id", "received_at", -1, 0 },
        { "events", "category_received", "category", "received_at", -1, 0 },
        { "events", "received_at", "received_at", NULL, 0, 0 },
        { "alerts", "notify_matched", "notify", "matched_at", -1, 0 },
    };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(specs); i++) {
        bson_t k;
        bson_init(&k);
        if (specs[i].k2) {
            bson_append_int32(&k, specs[i].k1, 1);
            bson_append_int32(&k, specs[i].k2, specs[i].d2);
        } else bson_append_int32(&k, specs[i].k1, specs[i].k1[0] == 'r' ? -1 : 1);
        int rc = bson_finish(&k);
        if (rc == 0) rc = mongo_create_index(c, specs[i].coll, &k, specs[i].name, specs[i].unique);
        bson_free(&k);
        if (rc != 0) return rc;
    }
    return 0;
}

void api_register(void) {
    struct { int m; const char *p; int f; http_handler h; } routes[] = {
        { HTTP_POST,   "/api/login",     0,                          h_login },
        { HTTP_POST,   "/api/logout",    ROUTE_AUTH,                 h_logout },
        { HTTP_GET,    "/api/webhooks",  ROUTE_AUTH,                 h_webhook_list },
        { HTTP_POST,   "/api/webhooks",  ROUTE_AUTH,                 h_webhook_create },
        { HTTP_DELETE, "/api/webhooks/", ROUTE_AUTH | ROUTE_PREFIX,  h_webhook_delete },
        { HTTP_GET,    "/api/events",    ROUTE_AUTH,                 h_events },
        { HTTP_GET,    "/api/events/",   ROUTE_AUTH | ROUTE_PREFIX,  h_event_get },
        { HTTP_GET,    "/api/rules",     ROUTE_AUTH,                 h_rule_list },
        { HTTP_POST,   "/api/rules",     ROUTE_AUTH,                 h_rule_create },
        { HTTP_DELETE, "/api/rules/",    ROUTE_AUTH | ROUTE_PREFIX,  h_rule_delete },
        { HTTP_POST,   "/api/search",    ROUTE_AUTH,                 h_search },
        { HTTP_GET,    "/api/alerts",    ROUTE_AUTH,                 h_alerts },
        { HTTP_POST,   "/hook/",         ROUTE_PREFIX,               h_hook },
    };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(routes); i++) {
        int rc = router_add(routes[i].m, routes[i].p, routes[i].f, routes[i].h);
        if (rc != 0) siem_log("router_add %s failed: %s", routes[i].p, strerror(-rc));
    }
}
