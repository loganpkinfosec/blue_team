/* api.c — REST handlers (login/logout/webhooks/events/rules/search); ingest lives in hook.c. OWNER: crew-1.
 * Every handler gets its worker's Mongo connection in req->db (may be NULL → 503). Conn is not
 * thread-safe, never shared. No mongo_* call is made inside a find callback. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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
#include "notify.h"
#include "query.h"
#include "rules.h"
#include "savedq.h"
#include "alerts_api.h"
#include "hook.h"
#include "proctree.h"
#include "schema.h"
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

#define NAME_MAX_B   128
#define DESC_MAX_B   1024
#define LIST_MAX     1000
#define EVENTS_DEF   50
#define EVENTS_MAX   500
#define EVENTS_OUT_MAX ((size_t)32 << 20)   /* cap on one GET /api/events response body */
#define LOGIN_BODY_MAX 1024

static char g_base[256];
static size_t g_base_n;

int api_init(const char *base_url) {
    if (!base_url) return -EINVAL;
    size_t n = strlen(base_url);
    while (n && base_url[n - 1] == '/') n--;
    if (n <= 8 || n >= sizeof g_base || memcmp(base_url, "https://", 8)) return -EINVAL;   /* wss URLs reuse it (D45) */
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

/* D45: https://…/hook/<token> for post, wss://…/hook/<token> for websocket (g_base is https://…, see api_init). */
static int append_hook_url(buf_t *b, int ws, const char *tok, size_t n) {
    int rc = ws ? buf_append_str(b, "wss") : buf_append_str(b, "https");
    if (!rc) rc = buf_append(b, g_base + 5, g_base_n - 5);
    if (!rc) rc = buf_append_str(b, "/hook/");
    return rc ? rc : buf_append(b, tok, n);   /* token alphabet is URL-safe, no escaping needed */
}

static const char *g_webhooks = "webhooks";   /* tests point it at a throw-away collection */
static char g_nginx_token[TOKEN_STR_LEN + 1];  /* D72: "" = no default webhook, or already ensured. Worker 0 only. */
static atomic_int g_token_idx;                 /* 1 = webhooks.token_unique confirmed by the server in this run */
#define RETRY_MIN_MS 5000
#define RETRY_MAX_MS 60000
static int64_t g_retry_at;                     /* api_worker_tick, worker 0 only: 0 = at the next tick */
static int g_retry_ms, g_retry_rc;             /* current backoff; last failure logged by a retry */

void api_set_webhooks_collection(const char *coll) { g_webhooks = coll ? coll : "webhooks"; atomic_store(&g_token_idx, 0); }

int api_set_nginx_log_token(const char *token) {
    secure_zero(g_nginx_token, sizeof g_nginx_token);
    g_retry_at = 0;
    g_retry_ms = g_retry_rc = 0;
    if (!token || !token[0]) return 0;
    if (!token_validate_custom((str_t){ token, strlen(token) }, NULL)) return -EINVAL;
    memcpy(g_nginx_token, token, TOKEN_STR_LEN);   /* validated: exactly TOKEN_STR_LEN chars; [TOKEN_STR_LEN] is 0 */
    return 0;
}

/* The server's error text can quote a whole token (duplicate key), and it stays on the connection until the next
 * server reply, so a later transport error would log it. Called after every failed command that carried or indexed
 * tokens: a ping replaces the text; if that fails too, mongo_reconnect clears it before it does anything else. */
static void conn_scrub(mongo_conn *c) {
    if (!mongo_last_error(c)[0]) return;
    int rc = -EPIPE;
    if (mongo_is_open(c)) {
        bson_t ping;
        buf_t rep = { 0 };
        bson_init(&ping);
        bson_append_int32(&ping, "ping", 1);
        rc = bson_finish(&ping);
        if (rc == 0) rc = mongo_command(c, &ping, &rep);
        bson_free(&ping);
        buf_free(&rep);
    }
    if (rc != 0) (void)mongo_reconnect(c);   /* result: the caller reports its own error, and the next use sees the state */
}

/* Builds (or confirms) the unique index on webhooks.token. Cheap when it exists. Any worker, own connection. */
static int token_index_ensure(mongo_conn *c) {
    if (atomic_load(&g_token_idx)) return 0;
    bson_t k;
    bson_init(&k);
    bson_append_int32(&k, "token", 1);
    int rc = bson_finish(&k);
    if (rc == 0) rc = mongo_create_index(c, g_webhooks, &k, "token_unique", 1);
    bson_free(&k);
    if (rc == 0) atomic_store(&g_token_idx, 1);
    else {
        siem_log("index webhooks.token_unique: %s (code %d; text withheld: may quote a token)", strerror(-rc), mongo_last_code(c));
        conn_scrub(c);
    }
    return rc;
}

typedef struct {
    str_t name, desc, cat, email_to;   /* email_to empty = default recipient (field omitted) */
    int alert, email, ws, user_token;
} webhook_def;

/* Builds and inserts one webhook. 0, -EEXIST on a duplicate key (*dup_id: 1 = the _id, 0 = the token), or another
 * -errno. On failure the connection's error text is scrubbed; only its code is logged. */
static int webhook_insert(mongo_conn *c, const webhook_def *w, const char *token, const uint8_t oid[12], int *dup_id) {
    *dup_id = 0;
    bson_t doc;
    bson_init(&doc);
    bson_append_oid(&doc, "_id", oid);
    bson_append_cstr(&doc, "token", token);
    bson_append_utf8(&doc, "name", w->name.p, w->name.n);
    bson_append_utf8(&doc, "description", w->desc.p, w->desc.n);
    bson_append_utf8(&doc, "category", w->cat.p, w->cat.n);
    bson_append_bool(&doc, "alert_on_hit", w->alert);
    bson_append_bool(&doc, "email_on_alert", w->email);
    if (w->email_to.n) bson_append_utf8(&doc, "email_to", w->email_to.p, w->email_to.n);
    bson_append_cstr(&doc, "transport", w->ws ? "websocket" : "post");
    bson_append_cstr(&doc, "token_source", w->user_token ? "user" : "generated");   /* D71 */
    bson_append_datetime(&doc, "created_at", now_ms());
    bson_append_int64(&doc, "hit_count", 0);
    bson_append_null(&doc, "last_hit_at");
    int rc = bson_finish(&doc);
    if (rc == 0) rc = mongo_insert_one(c, g_webhooks, &doc);
    bson_free(&doc);
    if (rc == 0) return 0;
    if (rc == -EEXIST) *dup_id = strstr(mongo_last_error(c), "index: _id_ ") != NULL;
    else siem_log("webhook insert: %s (code %d; text withheld: may quote a token)", strerror(-rc), mongo_last_code(c));
    conn_scrub(c);
    return rc;
}

static const char NGINX_NAME[] = "nginx access log";

/* What to warn about in an existing default webhook: "" or " WARNING …". Every nginx request is a hit on it. */
int api_nginx_webhook_note(const uint8_t *doc, size_t len, char *out, size_t cap) {
    bson_iter it;
    str_t name = { "", 0 };
    int alert = 0, email = 0;
    if (bson_find(doc, len, "alert_on_hit", &it) == 1) (void)bson_iter_bool(&it, &alert);
    if (bson_find(doc, len, "email_on_alert", &it) == 1) (void)bson_iter_bool(&it, &email);
    if (bson_find(doc, len, "name", &it) == 1) (void)bson_iter_utf8(&it, &name);
    int other = !str_eq(name, NGINX_NAME);
    int n = !alert && !email && !other ? snprintf(out, cap, "%s", "")
          : snprintf(out, cap, " WARNING%s%s%s: every nginx request hits it", alert ? " alert_on_hit=on" : "",
                     email ? " email_on_alert=on" : "", other ? " name is not \"nginx access log\"" : "");
    return n < 0 || (size_t)n >= cap ? -ENOSPC : 0;
}

typedef struct { int found; char note[160]; } nginx_seen;

static int nginx_seen_cb(const uint8_t *doc, size_t len, void *ud) {
    nginx_seen *s = ud;
    s->found = 1;
    if (api_nginx_webhook_note(doc, len, s->note, sizeof s->note) != 0) s->note[0] = '\0';   /* cannot happen: fixed strings */
    return 1;
}

/* D72: makes sure the webhook the nginx access log is posted to exists; an existing one is never modified, only warned
 * about. Runs on worker 0's connection. Once it succeeds it is off until the next start, so deleting the webhook in
 * the UI sticks; until then the token stays set, which is what api_worker_tick retries on. */
int api_ensure_nginx_webhook(mongo_conn *c) {
    if (!g_nginx_token[0]) return 0;
    static const char DESC[] = "siem-nginx access log via syslog";
    const webhook_def w = { .name = { NGINX_NAME, sizeof NGINX_NAME - 1 }, .desc = { DESC, sizeof DESC - 1 },
                            .cat = { "service", 7 }, .email_to = { "", 0 }, .user_token = 1 };
    nginx_seen s = { 0, "" };
    bson_t f;
    bson_init(&f);
    bson_append_cstr(&f, "token", g_nginx_token);
    int rc = bson_finish(&f), created = 0;
    for (int attempt = 0; rc == 0 && attempt < 3; attempt++) {
        uint8_t oid[12];
        int dup_id;
        if ((rc = mongo_find(c, g_webhooks, &f, NULL, 1, nginx_seen_cb, &s)) != 0) { conn_scrub(c); break; }
        if (s.found || (rc = bson_oid_generate(oid)) != 0) break;
        rc = webhook_insert(c, &w, g_nginx_token, oid, &dup_id);
        if (rc == 0) { created = 1; break; }
        if (rc == -EEXIST && attempt < 2) rc = 0;   /* someone else just made it (the find sees it), or an _id collision */
    }
    bson_free(&f);
    if (rc != 0) {
        if (rc != g_retry_rc) siem_log("warning: nginx log webhook (%.6s…) not ensured: %s", g_nginx_token, strerror(-rc));
        return rc;
    }
    siem_log("nginx log webhook: %s (%.6s…)%s", created ? "created" : "present", g_nginx_token, s.note);
    secure_zero(g_nginx_token, sizeof g_nginx_token);
    return 0;
}

void api_worker_tick(mongo_conn *c, int64_t mono_now_ms) {
    if (!c || !g_nginx_token[0] || mono_now_ms < g_retry_at) return;
    int rc = mongo_is_open(c) ? 0 : mongo_reconnect(c);
    if (rc == 0) rc = api_ensure_nginx_webhook(c);
    if (rc == 0) return;
    g_retry_rc = rc;   /* the same error again is not logged again */
    g_retry_ms = !g_retry_ms ? RETRY_MIN_MS : g_retry_ms < RETRY_MAX_MS / 2 ? g_retry_ms * 2 : RETRY_MAX_MS;
    g_retry_at = mono_now_ms + g_retry_ms;
}

/* D71: "token" is optional ("" or absent = generate one). 400 bad_token + reason, 409 token_taken, 503
 * token_index_unavailable while the unique index that detects a duplicate is not confirmed (only for a user token). */
static int h_webhook_create(const http_req *req, http_resp *resp) {
    json_doc *d;
    if (!parse_object(req, resp, 8192, &d)) return 0;
    const json_val *root = json_root(d);
    str_t name = { "", 0 }, desc = { "", 0 }, cat = { "", 0 }, tr, eto = { "", 0 }, utok = { "", 0 };
    int have_name = 0, have_cat = 0, alert = 0, ws = 0, email = 0;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "name")) { if (json_get_str(m, &name) != 0) goto bad; have_name = 1; }
        else if (str_eq(k, "description")) { if (json_get_str(m, &desc) != 0) goto bad; }
        else if (str_eq(k, "category")) { if (json_get_str(m, &cat) != 0) goto bad; have_cat = 1; }
        else if (str_eq(k, "alert_on_hit")) { if (json_get_bool(m, &alert) != 0) goto bad; }
        else if (str_eq(k, "email_on_alert")) { if (json_get_bool(m, &email) != 0) goto bad; }   /* D62 */
        else if (str_eq(k, "email_to")) { if (json_get_str(m, &eto) != 0 || !rules_email_ok(eto)) goto bad; }
        else if (str_eq(k, "token")) { if (json_get_str(m, &utok) != 0) goto bad; }   /* D71 */
        else if (str_eq(k, "transport")) {   /* D45: "post" (default) | "websocket", immutable after creation */
            if (json_get_str(m, &tr) != 0 || !(str_eq(tr, "post") || (ws = str_eq(tr, "websocket")))) goto bad;
        } else goto bad;
    }
    if (!have_name || !have_cat || name.n < 1 || name.n > NAME_MAX_B || desc.n > DESC_MAX_B || !category_ok(cat) ||
        has_nul(name) || has_nul(desc))
        goto bad;
    const char *why = "format";
    if (utok.n && !token_validate_custom(utok, &why)) {
        char e[64];
        int n = snprintf(e, sizeof e, "{\"error\":\"bad_token\",\"reason\":\"%s\"}", why);   /* why: one of three constants */
        json_free(d);
        return n > 0 && (size_t)n < sizeof e ? resp_json(resp, 400, e, (size_t)n) : -EIO;
    }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    if (utok.n && token_index_ensure(req->db) != 0) {   /* no index = duplicates would go unnoticed */
        static const char E[] = "{\"error\":\"token_index_unavailable\"}";
        json_free(d);
        return resp_json(resp, 503, E, sizeof E - 1);
    }

    const webhook_def w = { .name = name, .desc = desc, .cat = cat, .email_to = eto,
                            .alert = alert, .email = email, .ws = ws, .user_token = utok.n != 0 };
    char token[TOKEN_STR_LEN + 8];
    uint8_t oid[12];
    char hex[25];
    int rc = 0, taken = 0, dup_id;
    if (w.user_token) { memcpy(token, utok.p, TOKEN_STR_LEN); token[TOKEN_STR_LEN] = '\0'; }   /* validated length */
    for (int attempt = 0; attempt < 3; attempt++) {
        if ((!w.user_token && (rc = token_generate(token, sizeof token)) != 0) || (rc = bson_oid_generate(oid)) != 0) {
            json_free(d);
            secure_zero(token, sizeof token);
            return -EIO;
        }
        bson_oid_to_hex(oid, hex);
        rc = webhook_insert(req->db, &w, token, oid, &dup_id);
        if (rc != -EEXIST) break;
        if (!dup_id && w.user_token) { taken = 1; break; }
        /* else a generated token or the _id collided: retry with new ones (astronomically unlikely) */
    }
    json_free(d);
    if (rc != 0) {
        secure_zero(token, sizeof token);
        if (taken) {
            static const char E[] = "{\"error\":\"token_taken\"}";
            return resp_json(resp, 409, E, sizeof E - 1);
        }
        return rc == -ENOMEM ? rc : db_error(req, resp, "insert webhook", rc);
    }

    buf_t out = { 0 };
    rc = buf_append_str(&out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&out, hex);
    if (!rc) rc = buf_append_str(&out, "\",\"token\":\"");
    if (!rc) rc = buf_append_str(&out, token);
    if (!rc) rc = buf_append_str(&out, ws ? "\",\"transport\":\"websocket\",\"url\":\"" : "\",\"transport\":\"post\",\"url\":\"");
    if (!rc) rc = append_hook_url(&out, ws, token, strlen(token));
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
    int alert = 0, ws = 0, user_tok = 0;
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
        else if (!strcmp(it.key, "transport")) { str_t t; ws = bson_iter_utf8(&it, &t) == 0 && str_eq(t, "websocket"); }   /* D45: missing = post */
        else if (!strcmp(it.key, "token_source")) { str_t t; user_tok = bson_iter_utf8(&it, &t) == 0 && str_eq(t, "user"); }   /* D71: missing = generated */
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
    if (!rc) rc = buf_append_str(&c->out, alert ? ",\"alert_on_hit\":true" : ",\"alert_on_hit\":false");
    if (!rc) {   /* D62 */
        int em; size_t tn; char to[RULE_EMAIL_MAX + 1];
        rules_email_from_bson(doc, len, &em, to, &tn);
        rc = rules_email_json(&c->out, em, (str_t){ to, tn });
    }
    if (!rc) rc = buf_append_str(&c->out, ws ? ",\"transport\":\"websocket\",\"url\":\"" : ",\"transport\":\"post\",\"url\":\"");
    if (!rc) rc = append_hook_url(&c->out, ws, tok.p, tok.n);
    if (!rc) rc = buf_append_str(&c->out, user_tok ? "\",\"token_source\":\"user\"" : "\",\"token_source\":\"generated\"");
    if (!rc) rc = buf_append_str(&c->out, ",\"created_at\":");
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
    if (rc == 0) rc = mongo_find(req->db, g_webhooks, NULL, &sort, LIST_MAX, webhook_list_cb, &c);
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

static int send_list(const http_req *req, http_resp *resp, const char *coll, const bson_t *filter, const bson_t *sort,
                     int limit, mongo_doc_cb cb, const char *head, const char *tail);

/* M13 PATCH /api/webhooks/{id} {description?, alert_on_hit?, email_on_alert?, email_to?}: the mutable settings.
 * name/category/transport/token are fixed at creation (400); unknown keys 400; missing webhook 404. 200 = the
 * webhook as GET /api/webhooks lists it. The meta-gen bump makes the collector's token cache refetch it (~1 s). */
static int h_webhook_patch(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/webhooks/";
    if (req->query.n || req->path.n <= sizeof P - 1) return not_found(resp);
    uint8_t oid[12];
    if (bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0) return bad_request(resp, "invalid id");
    json_doc *d;
    if (!parse_object(req, resp, 8192, &d)) return 0;
    const json_val *root = json_root(d);
    str_t desc = { "", 0 }, eto = { "", 0 };
    int have_desc = 0, have_alert = 0, have_email = 0, have_to = 0, alert = 0, email = 0;
    const char *why = "invalid webhook settings";
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "description")) {
            if (json_get_str(m, &desc) != 0 || desc.n > DESC_MAX_B || has_nul(desc)) goto bad;
            have_desc = 1;
        } else if (str_eq(k, "alert_on_hit")) { if (json_get_bool(m, &alert) != 0) goto bad; have_alert = 1; }
        else if (str_eq(k, "email_on_alert")) { if (json_get_bool(m, &email) != 0) goto bad; have_email = 1; }
        else if (str_eq(k, "email_to")) { if (json_get_str(m, &eto) != 0 || !rules_email_ok(eto)) goto bad; have_to = 1; }
        else if (str_eq(k, "name") || str_eq(k, "category") || str_eq(k, "transport") || str_eq(k, "token")) {
            why = "immutable field";
            goto bad;
        } else goto bad;
    }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    bson_t f, u;
    bson_init(&f);
    bson_init(&u);
    bson_append_oid(&f, "_id", oid);
    bson_append_doc_begin(&u, "$set");
    if (have_desc) bson_append_utf8(&u, "description", desc.p, desc.n);
    if (have_alert) bson_append_bool(&u, "alert_on_hit", alert);
    if (have_email) bson_append_bool(&u, "email_on_alert", email);
    if (have_to && eto.n) bson_append_utf8(&u, "email_to", eto.p, eto.n);
    bson_append_datetime(&u, "updated_at", now_ms());   /* keeps $set non-empty for a {} patch */
    bson_append_doc_end(&u);
    if (have_to && !eto.n) {   /* "" = back to the default recipient */
        bson_append_doc_begin(&u, "$unset");
        bson_append_cstr(&u, "email_to", "");
        bson_append_doc_end(&u);
    }
    int rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&u);
    if (rc == 0) rc = mongo_update_one(req->db, g_webhooks, &f, &u);
    bson_free(&u);
    json_free(d);
    if (rc == 0) {
        (void)meta_gen_bump(req->db, "webhooks");   /* D34: collector token cache refetches within ~1 s */
        rc = send_list(req, resp, g_webhooks, &f, NULL, 1, webhook_list_cb, "", "");
    } else if (rc == -ENOENT) rc = not_found(resp);
    else if (rc != -ENOMEM) rc = db_error(req, resp, "update webhook", rc);
    bson_free(&f);
    return rc;
bad:
    json_free(d);
    return bad_request(resp, why);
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
    if (rc == 0) rc = mongo_delete_one(req->db, g_webhooks, &f);
    bson_free(&f);
    if (rc != 0 && rc != -ENOENT) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "delete webhook", rc);
    (void)meta_gen_bump(req->db, "webhooks");   /* D34: the collector drops its token cache within ~1 s */
    /* D49: also on 404, so a retry after a failed drop below still cleans the rules up */
    int dr = rules_drop_source(req->db, oid);
    if (dr != 0) {
        siem_log("webhook deleted but dropping it from rules failed: %s", strerror(-dr));
        return dr == -ENOMEM ? -ENOMEM : db_error(req, resp, "drop rule source", dr);
    }
    if (rc == -ENOENT) return not_found(resp);
    resp->status = 204;
    return 0;
}

/* ------------------------------------------------------------------ events */

typedef struct { buf_t out; int n; int err; } ev_ctx;

/* M15 D69 (crew-2): ,"schema":"<id>"|null. Detected only for category "endpoint" with a body document; one acquire/release per row
 * (detection is per body). 0 ok, else buf error. */
static int append_schema(buf_t *b, str_t cat, const uint8_t *body, size_t bodyn) {
    const schema_t *s = NULL;
    if (body && cat.n == 8 && !memcmp(cat.p, "endpoint", 8)) s = schema_acquire_detect(body, bodyn);
    int rc = buf_append_str(b, ",\"schema\":");
    if (!rc) rc = s ? json_write_str(b, schema_id(s), strlen(schema_id(s))) : buf_append_str(b, "null");
    if (s) schema_release(s);
    return rc;
}

static int event_cb(const uint8_t *doc, size_t len, void *ud) {
    ev_ctx *c = ud;
    bson_iter it;
    str_t cat = { "", 0 }, ip = { "", 0 }, ctype = { "", 0 }, raw = { "", 0 };
    const uint8_t *oid = NULL, *woid = NULL, *bin = NULL, *body = NULL;
    size_t binn = 0, bodyn = 0;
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
        else if (!strcmp(it.key, "body") && it.type == BSON_T_DOC) { if (bson_iter_doc(&it, &body, &bodyn) != 0) body = NULL; }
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
    if (!rc) rc = append_schema(&c->out, cat, body, bodyn);   /* M15 D69: crew-2 */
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

/* query: [webhook=<24hex> (alerts: or webhook_id=)] [limit=<1..500>] [all=0|1, rules=<24hex>,.. (≤256), alerts_list_param keys: only for alerts];
 * strict, no decoding needed. 0 ok, -EINVAL bad. */
static int parse_events_query(str_t q, int *have_wh, uint8_t oid[12], int *limit, int *all, uint8_t (*rules)[12], int *nrules,
                              alerts_list_def *lst) {
    *have_wh = 0;
    if (all) *all = 0, *nrules = 0;
    *limit = EVENTS_DEF;
    int seen_limit = 0;
    size_t i = 0;
    while (i < q.n) {
        size_t e = i;
        while (e < q.n && q.p[e] != '&') e++;
        const char *s = q.p + i;
        size_t n = e - i;
        i = e + 1;
        size_t wl = n >= 8 && !memcmp(s, "webhook=", 8) ? 8 : lst && n >= 11 && !memcmp(s, "webhook_id=", 11) ? 11 : 0;   /* M13 alias, alerts */
        if (wl) {
            if (*have_wh || bson_oid_from_hex(s + wl, n - wl, oid) != 0) return -EINVAL;
            *have_wh = 1;
        } else if (all && n == 5 && !memcmp(s, "all=", 4) && (s[4] == '0' || s[4] == '1')) {
            *all = s[4] == '1';
        } else if (all && n > 6 && !memcmp(s, "rules=", 6)) {
            if (*nrules || (*nrules = alerts_parse_ids(s + 6, n - 6, rules, ALERTS_RULES_MAX)) < 0) return -EINVAL;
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
        } else if (!lst || alerts_list_param(s, n, lst) != 0) return -EINVAL;
    }
    return 0;
}

static int h_events(const http_req *req, http_resp *resp) {
    int have_wh, limit;
    uint8_t oid[12];
    if (parse_events_query(req->query, &have_wh, oid, &limit, NULL, NULL, NULL, NULL) != 0) return bad_request(resp, "invalid query");
    if (!db_ready(req, resp)) return 0;
    schema_registry_maybe_reload();   /* M15 D69 (crew-2): once per response, for the rows' "schema" (rate-limited, cheap) */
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
    int stop = event_cb(doc, len, ud);   /* 1 with err 0 = response size cap reached: still finish this item */
    if (c->err) return 1;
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
    return stop || rc;
}

static int h_event_get(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/events/";
    uint8_t oid[12];
    if (req->query.n || bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0)
        return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    schema_registry_maybe_reload();   /* M15 D69 (crew-2) */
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

/* D51: parses and validates a POST/PUT /api/rules body (rules_def_parse) and checks its sources exist.
 * 1 = ok (the caller frees *d after use: r points into it); else the handler's return value, *d already freed. */
static int rule_body(const http_req *req, http_resp *resp, json_doc **d, rule_def *r) {
    if (!parse_object(req, resp, 262144, d)) return 0;   /* D36: up to 32 terms of 1024 B, JSON-escaped */
    char err[160];
    int rc = rules_def_parse(json_root(*d), r, err, sizeof err);
    if (rc != 0) { if (rc != -ENOMEM) rc = bad_request(resp, err); }
    else if (!db_ready(req, resp)) rc = 0;
    else if ((rc = rules_sources_exist(req->db, (const uint8_t (*)[12])r->src, r->nsrc)) == 0) return 1;
    else if (rc == -ENOENT) rc = resp_error(resp, 400, "unknown_source", "unknown webhook id in sources");
    else if (rc != -ENOMEM) rc = db_error(req, resp, "check rule sources", rc);
    json_free(*d);
    *d = NULL;
    return rc;
}

/* The editable fields, shared by insert and the PUT $set. */
static void rule_fields_append(bson_t *doc, const rule_def *r, int update) {
    bson_append_utf8(doc, "name", r->name.p, r->name.n);
    bson_append_utf8(doc, "mode", r->mode.p, r->mode.n);
    if (r->basic) { append_cats(doc, "present", r->terms[0], r->nterm[0]); append_cats(doc, "absent", r->terms[1], r->nterm[1]); }
    else bson_append_utf8(doc, "pattern", r->pat.p, r->pat.n);
    rules_sources_append(doc, "sources", (const uint8_t (*)[12])r->src, r->nsrc);
    bson_append_bool(doc, "enabled", r->enabled);
    /* D62: create always stores email_on_alert (default false); PUT changes it, and email_to, only when supplied. */
    if (!update || r->have_email) bson_append_bool(doc, "email_on_alert", r->email);
    if (r->have_to && r->email_to.n) bson_append_utf8(doc, "email_to", r->email_to.p, r->email_to.n);
}

static int h_rule_create(const http_req *req, http_resp *resp) {
    json_doc *d;
    rule_def r;
    int rc = rule_body(req, resp, &d, &r);
    if (rc != 1) return rc;
    uint8_t oid[12];
    char hex[25];
    if (bson_oid_generate(oid) != 0) { json_free(d); return -EIO; }
    bson_oid_to_hex(oid, hex);
    bson_t doc;
    bson_init(&doc);
    bson_append_oid(&doc, "_id", oid);
    rule_fields_append(&doc, &r, 0);
    bson_append_datetime(&doc, "created_at", now_ms());
    rc = bson_finish(&doc);
    if (rc == 0) rc = mongo_insert_one(req->db, "rules", &doc);
    bson_free(&doc);
    json_free(d);
    if (rc != 0) return rc == -ENOMEM ? -ENOMEM : db_error(req, resp, "insert rule", rc);
    (void)meta_gen_bump(req->db, "rules");   /* D34: the collector rebuilds within ~1 s; failure is logged */
    char out[64];
    int n = snprintf(out, sizeof out, "{\"id\":\"%s\"}", hex);
    return resp_json(resp, 201, out, (size_t)n);
}

static int rule_list_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t name = { "", 0 }, mode = { "", 0 }, pat = { "", 0 };
    const uint8_t *oid = NULL, *srcs = NULL, *pres = NULL, *abs = NULL;
    size_t srcn = 0, presn = 0, absn = 0;
    int64_t created = 0;
    int enabled = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "pattern")) (void)bson_iter_utf8(&it, &pat);
        else if (!strcmp(it.key, "sources")) (void)bson_iter_doc(&it, &srcs, &srcn);
        else if (!strcmp(it.key, "present")) (void)bson_iter_doc(&it, &pres, &presn);
        else if (!strcmp(it.key, "absent")) (void)bson_iter_doc(&it, &abs, &absn);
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
    int basic = str_eq(mode, "basic");   /* D36: basic items carry present/absent instead of pattern */
    if (!rc && !basic) rc = buf_append_str(&c->out, ",\"pattern\":");
    if (!rc && !basic) rc = append_jstr(&c->out, pat);
    if (!rc) rc = buf_append_str(&c->out, ",\"sources\":");
    if (!rc) rc = rules_sources_json(&c->out, srcs, srcn);
    const struct { const char *key; const uint8_t *a; size_t n; } arr[2] = {
        { ",\"present\":[", pres, presn }, { "],\"absent\":[", abs, absn } };
    for (int k = 0; basic && k < 2; k++) {
        bson_iter ci;
        int first = 1;
        if (!rc) rc = buf_append_str(&c->out, arr[k].key);
        if (!rc && arr[k].a && bson_iter_init(&ci, arr[k].a, arr[k].n) == 0) {
            while (!rc && bson_iter_next(&ci) > 0) {
                str_t cs;
                if (bson_iter_utf8(&ci, &cs) != 0) continue;
                if (!first) rc = buf_append_byte(&c->out, ',');
                first = 0;
                if (!rc) rc = append_jstr(&c->out, cs);
            }
        }
    }
    if (!rc && basic) rc = buf_append_byte(&c->out, ']');
    if (!rc) {   /* D62 */
        int em; size_t tn; char to[RULE_EMAIL_MAX + 1];
        rules_email_from_bson(doc, len, &em, to, &tn);
        rc = rules_email_json(&c->out, em, (str_t){ to, tn });
    }
    if (!rc) rc = buf_append_str(&c->out, enabled ? ",\"enabled\":true,\"created_at\":" : ",\"enabled\":false,\"created_at\":");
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
    (void)meta_gen_bump(req->db, "rules");
    resp->status = 204;
    return 0;
}

/* D51: full replace of the editable fields; _id and created_at stay, updated_at is set. */
static int h_rule_update(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/rules/";
    uint8_t oid[12];
    if (req->query.n || bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0)
        return not_found(resp);
    json_doc *d;
    rule_def r;
    int rc = rule_body(req, resp, &d, &r);
    if (rc != 1) return rc;
    bson_t f, u;
    bson_init(&f);
    bson_init(&u);
    bson_append_oid(&f, "_id", oid);
    bson_append_doc_begin(&u, "$set");
    rule_fields_append(&u, &r, 1);
    bson_append_datetime(&u, "updated_at", now_ms());
    bson_append_doc_end(&u);
    bson_append_doc_begin(&u, "$unset");   /* the other mode's fields, and legacy categories (else the D49 migration redoes sources) */
    if (r.basic) bson_append_cstr(&u, "pattern", "");
    else { bson_append_cstr(&u, "present", ""); bson_append_cstr(&u, "absent", ""); }
    bson_append_cstr(&u, "categories", "");
    if (r.have_to && !r.email_to.n) bson_append_cstr(&u, "email_to", "");   /* "" = back to the default recipient */
    bson_append_doc_end(&u);
    rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&u);
    if (rc == 0) rc = mongo_update_one(req->db, "rules", &f, &u);
    bson_free(&u);
    json_free(d);
    if (rc == 0) {
        (void)meta_gen_bump(req->db, "rules");   /* same rebuild path as create */
        rc = send_list(req, resp, "rules", &f, NULL, 1, rule_list_cb, "", "");
    } else if (rc == -ENOENT) rc = not_found(resp);
    else if (rc != -ENOMEM) rc = db_error(req, resp, "update rule", rc);
    bson_free(&f);
    return rc;
}

/* alert documents → JSON (same field names as stored, ids as hex). */
static int alert_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t rname = { "", 0 }, mode = { "", 0 }, cat = { "", 0 }, status = { "open", 4 }, kind = { "rule", 4 }, est = { "", 0 };
    str_t eerr = { "", 0 };
    int64_t eat = 0, etries = 0;
    int have_eat = 0;
    const uint8_t *oid = NULL, *rid = NULL, *eid = NULL, *wid = NULL, *clo = NULL;
    size_t clen = 0;
    int64_t at = 0;
    int64_t off = -1;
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
        else if (!strcmp(it.key, "offset")) (void)bson_iter_as_int64(&it, &off);   /* basic rules only (D36) */
        else if (!strcmp(it.key, "status")) (void)bson_iter_utf8(&it, &status);
        else if (!strcmp(it.key, "kind")) (void)bson_iter_utf8(&it, &kind);          /* M13; absent = rule */
        else if (!strcmp(it.key, "email_state")) (void)bson_iter_utf8(&it, &est);   /* D62 */
        else if (!strcmp(it.key, "email_at")) have_eat = bson_iter_datetime(&it, &eat) == 0;
        else if (!strcmp(it.key, "email_attempts")) { if (bson_iter_as_int64(&it, &etries) != 0) etries = 0; }
        else if (!strcmp(it.key, "email_err")) { if (bson_iter_utf8(&it, &eerr) != 0) eerr = (str_t){ "", 0 }; }
        else if (!strcmp(it.key, "closure") && it.type == BSON_T_DOC) (void)bson_iter_doc(&it, &clo, &clen);   /* M10 */
    }
    int hit = str_eq(kind, "hit");   /* M13: hit alerts have rule_id:null */
    if (r < 0 || !oid || (!rid && !hit) || !eid || !wid || (!hit && !str_eq(kind, "rule"))) { c->err = -EBADMSG; return 1; }
    char ah[25], rh[25], eh[25], wh[25];
    bson_oid_to_hex(oid, ah); bson_oid_to_hex(eid, eh); bson_oid_to_hex(wid, wh);
    if (rid) bson_oid_to_hex(rid, rh);
    int rc = 0;
    if (c->n++) rc = buf_append_byte(&c->out, ',');
    if (!rc) rc = buf_append_str(&c->out, "{\"id\":\"");
    if (!rc) rc = buf_append_str(&c->out, ah);
    if (!rc) rc = buf_append_str(&c->out, hit ? "\",\"kind\":\"hit\"" : "\",\"kind\":\"rule\"");
    if (!rc) rc = buf_append_str(&c->out, rid ? ",\"rule_id\":\"" : ",\"rule_id\":null");
    if (!rc && rid) rc = buf_append_str(&c->out, rh);
    if (!rc) rc = buf_append_str(&c->out, rid ? "\",\"rule_name\":" : ",\"rule_name\":");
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
    if (!rc && off >= 0) { rc = buf_append_str(&c->out, ",\"offset\":"); if (!rc) rc = append_i64(&c->out, off); }
    if (!rc) rc = buf_append_str(&c->out, notify ? ",\"notify\":true,\"status\":" : ",\"notify\":false,\"status\":");
    if (!rc) rc = append_jstr(&c->out, status);
    if (!rc && est.n) { rc = buf_append_str(&c->out, ",\"email_state\":"); if (!rc) rc = append_jstr(&c->out, est); }   /* D62 */
    if (!rc) rc = alerts_email_json(&c->out, have_eat, eat, etries, eerr);   /* D62: delivery fields, each only when set */
    if (!rc && clo) { rc = buf_append_str(&c->out, ",\"closure\":"); if (!rc) rc = alerts_closure_json(&c->out, clo, clen); }
    if (!rc) rc = buf_append_byte(&c->out, '}');
    if (rc) { c->err = rc; return 1; }
    return 0;
}

/* D66: GET /api/alerts/{id} → the alert object, the same shape as a list item (closure and email_* included). */
static int h_alert_one(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/alerts/";
    if (req->query.n) return bad_request(resp, "unexpected query");
    if (req->path.n <= sizeof P - 1 || memchr(req->path.p + sizeof P - 1, '/', req->path.n - (sizeof P - 1))) return not_found(resp);
    uint8_t oid[12];
    if (req->path.n - (sizeof P - 1) != 24 || bson_oid_from_hex(req->path.p + sizeof P - 1, 24, oid) != 0)
        return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    int rc = bson_finish(&f);
    list_ctx c = { { 0 }, 0, 0 };
    if (rc == 0) rc = mongo_find(req->db, "alerts", &f, NULL, 1, alert_cb, &c);
    bson_free(&f);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0 && c.n == 0) { buf_free(&c.out); return not_found(resp); }
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -ENOMEM) return -ENOMEM;
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, "alerts", rc);
    }
    return send_buf(resp, 200, &c.out);
}

static int h_alerts(const http_req *req, http_resp *resp) {
    int have_wh, limit, all, nrules;
    uint8_t oid[12], rules[ALERTS_RULES_MAX][12];
    alerts_list_def lst = { 0 };
    bson_t filter, sort;
    bson_init(&filter);
    bson_init(&sort);
    if (parse_events_query(req->query, &have_wh, oid, &limit, &all, rules, &nrules, &lst) != 0 ||
        alerts_list_filter(&filter, &sort, &lst) != 0) {
        bson_free(&filter);
        bson_free(&sort);
        return bad_request(resp, "invalid query");
    }
    if (!db_ready(req, resp)) { bson_free(&filter); bson_free(&sort); return 0; }
    if (!all) bson_append_bool(&filter, "notify", 1);
    if (have_wh) bson_append_oid(&filter, "webhook_id", oid);
    if (nrules) {
        bson_append_doc_begin(&filter, "rule_id");
        bson_append_array_begin(&filter, "$in");
        for (int i = 0; i < nrules; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_oid(&filter, k, rules[i]); }
        bson_append_array_end(&filter);
        bson_append_doc_end(&filter);
    }
    int rc = bson_finish(&filter);
    if (rc == 0) rc = bson_finish(&sort);
    if (rc == 0) rc = send_list(req, resp, "alerts", &filter, &sort, limit, alert_cb, "{\"alerts\":[", "]}");
    bson_free(&filter);
    bson_free(&sort);
    return rc;
}

#define HIST_MAX 200
#define SEARCH_WH_MAX 100
typedef struct {
    str_t mode, q, cats[5];
    int ncats, nwh, limit, asc, hn, have_cursor;
    int64_t from, to, cur_t;
    uint8_t cur_id[12];
    uint8_t wh[SEARCH_WH_MAX][12];
} search_req;

typedef struct {
    ev_ctx ev;
    const sq_query *q;
    const ac_automaton *a;
    ac_scratch *sc;
    uint64_t bits;
    int limit, count, full, more, truncated, have_last, hn, np, capped;
    long scanned;
    int64_t total, hfrom, hstep, last_t, cap_t;
    uint8_t last_id[12], cap_id[12];
    uint8_t page[EVENTS_MAX][12];   /* simple mode: _ids of the page, fetched with body afterwards */
    int64_t hist[HIST_MAX];
} srch_ctx;

static int srch_hit(int idx, size_t start, void *ud) {
    (void)start;
    ((srch_ctx *)ud)->bits |= 1ull << idx;
    return 0;
}

/* received_at + _id of an event doc: the sort / cursor key. 0 ok, -EBADMSG. */
static int ev_key(const uint8_t *doc, size_t len, int64_t *t, uint8_t id[12]) {
    bson_iter it;
    const uint8_t *o;
    if (bson_find(doc, len, "received_at", &it) != 1 || bson_iter_datetime(&it, t) != 0) return -EBADMSG;
    if (bson_find(doc, len, "_id", &it) != 1 || bson_iter_oid(&it, &o) != 0) return -EBADMSG;
    memcpy(id, o, 12);
    return 0;
}

/* A matching event: emit it while the page has room, else note that more exist and (s->count) keep counting. 1 = stop. */
static int srch_take(srch_ctx *s, const uint8_t *doc, size_t len) {
    int64_t t;
    uint8_t id[12];
    if (ev_key(doc, len, &t, id) != 0) { s->ev.err = -EBADMSG; return 1; }
    if (!s->full) {
        s->last_t = t;
        memcpy(s->last_id, id, 12);
        s->have_last = 1;
        if (s->a) {   /* scan docs carry no body: remember the _id, page_fetch emits it */
            memcpy(s->page[s->np], id, 12);
            if (++s->np >= s->limit) s->full = 1;
        } else {
            if (event_full_cb(doc, len, &s->ev)) { if (s->ev.err) return 1; s->full = 1; }   /* size cap */
            if (s->ev.n >= s->limit) s->full = 1;
        }
    } else {
        s->more = 1;
        if (!s->count) return 1;
    }
    if (s->count) {
        s->total++;
        if (s->hn) {
            int64_t b = (t - s->hfrom) / s->hstep;   /* prefilter keeps t in [from,to]; t == to lands in bucket hn */
            if (b >= 0) s->hist[b < s->hn ? b : s->hn - 1]++;
        }
    }
    return 0;
}

/* Every doc in scope arrives here in sort order. Simple mode scans the raw bytes with the query automaton. */
static int srch_cb(const uint8_t *doc, size_t len, void *ud) {
    srch_ctx *s = ud;
    s->scanned++;
    if (s->a) {
        bson_iter it;
        const uint8_t *p = (const uint8_t *)"";
        size_t n = 0;
        str_t str;
        uint8_t st;
        if (bson_find(doc, len, "raw", &it) == 1 && bson_iter_utf8(&it, &str) == 0) { p = (const uint8_t *)str.p; n = str.n; }
        else if (bson_find(doc, len, "raw_bin", &it) == 1) (void)bson_iter_binary(&it, &st, &p, &n);
        s->bits = 0;
        if (n && ac_scan(s->a, s->sc, p, n, srch_hit, s) < 0) { s->ev.err = -EIO; return 1; }
    }
    if ((!s->a || sq_eval(s->q, s->bits)) && srch_take(s, doc, len)) return 1;
    if (s->a && s->scanned >= SEARCH_SCAN_MAX) {
        s->truncated = 1;
        /* nothing matched is left unshown, so the next page may resume after this doc */
        if (!s->more && ev_key(doc, len, &s->last_t, s->last_id) == 0) s->have_last = 1;
        return 1;
    }
    return 0;
}

/* page_fetch row: full event in sort order; on the response size cap, remember where the page really ended. */
static int page_cb(const uint8_t *doc, size_t len, void *ud) {
    srch_ctx *s = ud;
    if (ev_key(doc, len, &s->cap_t, s->cap_id) != 0) { s->ev.err = -EBADMSG; return 1; }
    if (!event_full_cb(doc, len, &s->ev)) return 0;
    if (!s->ev.err) s->capped = 1;
    return 1;
}

/* Simple mode, second round trip: the page's events with body, {_id:{$in:[...]}} in the scan's sort order. */
static int page_fetch(mongo_conn *c, const bson_t *sort, srch_ctx *s) {
    bson_t f, proj;
    char k[12];
    bson_init(&f);
    bson_init(&proj);
    bson_append_doc_begin(&f, "_id");
    bson_append_array_begin(&f, "$in");
    for (int i = 0; i < s->np; i++) { snprintf(k, sizeof k, "%d", i); bson_append_oid(&f, k, s->page[i]); }
    bson_append_array_end(&f);
    bson_append_doc_end(&f);
    bson_append_int32(&proj, "token", 0);
    int rc = bson_finish(&f);
    if (rc == 0) rc = bson_finish(&proj);
    if (rc == 0) rc = mongo_find_ex(c, "events", &f, sort, &proj, s->np, 0, page_cb, s);
    if (rc == 0 && s->capped) {   /* rest of the page did not fit: next page resumes after the last one sent */
        s->last_t = s->cap_t;
        memcpy(s->last_id, s->cap_id, 12);
        s->more = 1;
    }
    bson_free(&f);
    bson_free(&proj);
    return rc;
}

static int ms_from_json(const json_val *v, int64_t *out) {
    double x;
    if (json_get_num(v, &x) != 0 || !(x >= 0 && x <= 4e15) || x != (double)(int64_t)x) return -EINVAL;
    *out = (int64_t)x;
    return 0;
}

/* Cursor = 16 hex digits of received_at ms + 24 hex digits of _id, lowercase. 0 ok, -EINVAL. */
static int cursor_parse(str_t c, int64_t *t, uint8_t id[12]) {
    uint64_t v = 0;
    if (c.n != 40) return -EINVAL;
    for (size_t i = 0; i < 40; i++)
        if (!((c.p[i] >= '0' && c.p[i] <= '9') || (c.p[i] >= 'a' && c.p[i] <= 'f'))) return -EINVAL;
    for (size_t i = 0; i < 16; i++) v = v << 4 | (uint64_t)(c.p[i] <= '9' ? c.p[i] - '0' : c.p[i] - 'a' + 10);
    if (v > (uint64_t)4e15) return -EINVAL;
    *t = (int64_t)v;
    return bson_oid_from_hex(c.p + 16, 24, id);
}

/* 0 ok, -EINVAL. Strings point into the JSON doc, which must outlive sr. */
static int search_parse(const json_val *root, search_req *r) {
    memset(&r->mode, 0, sizeof r->mode);
    memset(&r->q, 0, sizeof r->q);
    r->ncats = r->nwh = r->asc = r->hn = r->have_cursor = 0;
    r->limit = EVENTS_DEF;
    r->from = r->to = -1;
    int have_mode = 0, have_q = 0;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen }, v;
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
        else if (str_eq(k, "sort")) {
            if (json_get_str(m, &v) != 0 || !(str_eq(v, "desc") || str_eq(v, "asc"))) return -EINVAL;
            r->asc = str_eq(v, "asc");
        }
        else if (str_eq(k, "cursor")) {
            if (json_typeof(m) == JSON_NULL) continue;
            if (json_get_str(m, &v) != 0 || cursor_parse(v, &r->cur_t, r->cur_id) != 0) return -EINVAL;
            r->have_cursor = 1;
        }
        else if (str_eq(k, "histogram")) {
            const json_val *b = json_obj_get(m, "buckets");
            if (json_obj_len(m) != 1 || json_get_num(b, &x) != 0 || x < 1 || x > HIST_MAX || x != (int)x) return -EINVAL;
            r->hn = (int)x;
        }
        else return -EINVAL;
    }
    if (!have_mode || !have_q || !(str_eq(r->mode, "simple") || str_eq(r->mode, "nosql"))) return -EINVAL;
    if (r->hn && (r->from < 0 || r->to < 0)) return -EINVAL;
    if (r->from >= 0 && r->to >= 0 && r->to <= r->from) return -EINVAL;
    return (r->q.n > PATTERN_MAX_B || has_nul(r->q)) ? -EINVAL : 0;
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

/* Strictly after the cursor in sort order: (received_at, _id) past (t, id). */
static void append_cursor(bson_t *f, const char *key, const search_req *r) {
    const char *op = r->asc ? "$gt" : "$lt";
    bson_append_doc_begin(f, key);
    bson_append_doc_begin(f, "received_at");
    bson_append_datetime(f, r->asc ? "$gte" : "$lte", r->cur_t);   /* plain range for the index bounds */
    bson_append_doc_end(f);
    bson_append_array_begin(f, "$or");
    bson_append_doc_begin(f, "0");
    bson_append_doc_begin(f, "received_at");
    bson_append_datetime(f, op, r->cur_t);
    bson_append_doc_end(f);
    bson_append_doc_end(f);
    bson_append_doc_begin(f, "1");
    bson_append_datetime(f, "received_at", r->cur_t);
    bson_append_doc_begin(f, "_id");
    bson_append_oid(f, op, r->cur_id);
    bson_append_doc_end(f);
    bson_append_doc_end(f);
    bson_append_array_end(f);
    bson_append_doc_end(f);
}

/* Blank q / nosql totals: one `count`, or with a histogram one `$group` aggregate whose sum is the total.
 * Timeout (maxTimeMS, code 50) is not an error: total = -1, no histogram. 0 ok, <0 errno. */
static int srch_stats(mongo_conn *c, const bson_t *filt, srch_ctx *s) {
    bson_t cmd;
    buf_t rep = { 0 };
    bson_iter it, e;
    bson_init(&cmd);
    if (s->hn) {
        bson_append_cstr(&cmd, "aggregate", "events");
        bson_append_array_begin(&cmd, "pipeline");
        bson_append_doc_begin(&cmd, "0");
        bson_append_raw_doc(&cmd, "$match", 3, bson_data(filt), bson_len(filt));
        bson_append_doc_end(&cmd);
        bson_append_doc_begin(&cmd, "1");
        bson_append_doc_begin(&cmd, "$group");
        bson_append_doc_begin(&cmd, "_id");                  /* floor((received_at - from) / step) */
        bson_append_doc_begin(&cmd, "$floor");
        bson_append_array_begin(&cmd, "$divide");
        bson_append_doc_begin(&cmd, "0");
        bson_append_array_begin(&cmd, "$subtract");
        bson_append_cstr(&cmd, "0", "$received_at");
        bson_append_datetime(&cmd, "1", s->hfrom);
        bson_append_array_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_int64(&cmd, "1", s->hstep);
        bson_append_array_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_doc_begin(&cmd, "n");
        bson_append_int32(&cmd, "$sum", 1);
        bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_doc_end(&cmd);
        bson_append_array_end(&cmd);
        bson_append_doc_begin(&cmd, "cursor");
        bson_append_int32(&cmd, "batchSize", HIST_MAX + 1);  /* at most hn+1 groups: one reply, no getMore */
        bson_append_doc_end(&cmd);
    } else {
        bson_append_cstr(&cmd, "count", "events");
        bson_append_raw_doc(&cmd, "query", 3, bson_data(filt), bson_len(filt));
    }
    bson_append_int32(&cmd, "maxTimeMS", 5000);
    int rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(c, &cmd, &rep);
    bson_free(&cmd);
    if (rc == -EIO && mongo_last_code(c) == 50) { s->total = -1; s->hn = 0; buf_free(&rep); return 0; }
    if (rc == 0 && !s->hn)
        rc = (bson_find(rep.p, rep.len, "n", &it) == 1 && bson_iter_as_int64(&it, &s->total) == 0) ? 0 : -EBADMSG;
    else if (rc == 0) {
        const uint8_t *arr, *g;
        size_t an, gn;
        int r = 0;
        s->total = 0;
        if (bson_find(rep.p, rep.len, "cursor.firstBatch", &it) != 1 || bson_iter_doc(&it, &arr, &an) != 0 ||
            bson_iter_init(&e, arr, an) != 0) rc = -EBADMSG;
        while (rc == 0 && (r = bson_iter_next(&e)) > 0) {
            int64_t b, n;
            if (bson_iter_doc(&e, &g, &gn) != 0 || bson_find(g, gn, "_id", &it) != 1 || bson_iter_as_int64(&it, &b) != 0 ||
                bson_find(g, gn, "n", &it) != 1 || bson_iter_as_int64(&it, &n) != 0 || b < 0) { rc = -EBADMSG; break; }
            s->hist[b < s->hn ? b : s->hn - 1] += n;
            s->total += n;
        }
        if (rc == 0 && r < 0) rc = -EBADMSG;
    }
    buf_free(&rep);
    return rc;
}

/* Runs the query; fills s->ev.out and the counters. 0 ok, <0 errno/alloc; db failures answer `resp` and return 1. */
static int search_run(const http_req *req, http_resp *resp, const search_req *r, const sq_query *sq, const bson_t *user,
                      srch_ctx *s) {
    bson_t pre, sort, proj, filt;
    ac_automaton *a = NULL;
    mongo_conn *pc = NULL;
    char key[2] = "0";
    int rc = build_prefilter(&pre, r);
    bson_init(&sort);
    bson_init(&proj);
    bson_init(&filt);
    bson_append_int32(&sort, "received_at", r->asc ? 1 : -1);
    bson_append_int32(&sort, "_id", r->asc ? 1 : -1);
    if (sq) {   /* the scan reads only the raw bytes and the sort key; page_fetch brings the rest */
        bson_append_int32(&proj, "raw", 1);
        bson_append_int32(&proj, "raw_bin", 1);
        bson_append_int32(&proj, "received_at", 1);
    } else bson_append_int32(&proj, "token", 0);
    bson_append_array_begin(&filt, "$and");
    if (rc == 0) { bson_append_raw_doc(&filt, key, 3, bson_data(&pre), bson_len(&pre)); key[0]++; }
    if (bson_len(user)) { bson_append_raw_doc(&filt, key, 3, bson_data(user), bson_len(user)); key[0]++; }
    if (r->have_cursor) append_cursor(&filt, key, r);
    bson_append_array_end(&filt);
    if (rc == 0) rc = bson_finish(&sort);
    if (rc == 0) rc = bson_finish(&proj);
    if (rc == 0) rc = bson_finish(&filt);
    if (rc == 0) rc = buf_append_str(&s->ev.out, "{\"events\":[");
    if (rc == 0 && sq) {
        if (!db_ready(req, resp)) rc = 1;
        else {
            rc = ac_build(sq_terms(sq), sq_nterms(sq), &a);
            if (rc == 0) rc = ac_scratch_new(a, &s->sc);
            s->a = a;
            if (rc == 0) rc = mongo_find_ex(req->db, "events", &filt, &sort, &proj, 0, 0, srch_cb, s);
            if (rc == 0 && !s->ev.err && s->np) rc = page_fetch(req->db, &sort, s);
            if (rc != 0 && rc != -ENOMEM) { db_error(req, resp, "search", rc); rc = 1; }
        }
    } else if (rc == 0) {
        if (!(pc = dbpool_get(2000))) { db_down(resp); rc = 1; }
        if (rc == 0) rc = mongo_find_ex(pc, "events", &filt, &sort, &proj, r->limit + 1, 5000, srch_cb, s);
        if (rc == 0 && !r->have_cursor) rc = srch_stats(pc, &filt, s);
        if (rc != 0 && rc != -ENOMEM && pc) {
            siem_log("search failed: %s (%s)", strerror(-rc), mongo_last_error(pc));
            if (rc == -ETIMEDOUT || !mongo_is_open(pc)) db_down(resp);
            else resp_error(resp, 500, "internal", "search failed");
            rc = 1;
        }
    }
    if (pc) dbpool_put(pc, !mongo_is_open(pc));
    ac_free(a);
    bson_free(&pre); bson_free(&filt); bson_free(&sort); bson_free(&proj);
    if (rc == 0 && s->ev.err) { resp_error(resp, 500, "internal", "internal error"); rc = 1; }
    return rc;
}

/* Response tail after the events array: counters, next_cursor, histogram. */
static int search_tail(buf_t *b, const srch_ctx *s) {
    char t[160];
    int exact = s->total >= 0 && !s->truncated;
    int n = snprintf(t, sizeof t, "],\"scanned\":%ld,\"truncated\":%s,\"total\":%lld,\"total_exact\":%s,\"next_cursor\":",
                     s->scanned, s->truncated ? "true" : "false", (long long)s->total, exact ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof t) return -EIO;
    int rc = buf_append(b, t, (size_t)n);
    if (rc == 0 && (s->more || s->truncated) && s->have_last) {
        char h[25];
        bson_oid_to_hex(s->last_id, h);
        n = snprintf(t, sizeof t, "\"%016llx%s\"", (unsigned long long)s->last_t, h);
        rc = (n < 0 || (size_t)n >= sizeof t) ? -EIO : buf_append(b, t, (size_t)n);
    } else if (rc == 0) rc = buf_append_str(b, "null");
    if (rc == 0) rc = buf_append_str(b, ",\"histogram\":");
    if (rc == 0 && !s->hn) rc = buf_append_str(b, "null");
    else if (rc == 0) {
        rc = buf_append_str(b, "{\"from\":");
        if (rc == 0) rc = append_i64(b, s->hfrom);
        if (rc == 0) rc = buf_append_str(b, ",\"step_ms\":");
        if (rc == 0) rc = append_i64(b, s->hstep);
        if (rc == 0) rc = buf_append_str(b, ",\"counts\":[");
        for (int i = 0; rc == 0 && i < s->hn; i++) {
            if (i) rc = buf_append_byte(b, ',');
            if (rc == 0) rc = append_i64(b, s->hist[i]);
        }
        if (rc == 0) rc = buf_append_str(b, "]}");
    }
    if (rc == 0) rc = buf_append_byte(b, '}');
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
    int blank = 1, rc = search_parse(json_root(d), r);
    for (size_t i = 0; rc == 0 && i < r->q.n && blank; i++) blank = strchr(" \t\r\n", r->q.p[i]) != NULL;
    if (rc == 0 && !blank)
        rc = str_eq(r->mode, "simple") ? sq_parse(r->q.p, r->q.n, &sq, err, sizeof err)
                                       : nosql_filter_build(r->q.p, r->q.n, &user, err, sizeof err);
    if (rc != 0) { json_free(d); free(r); return bad_request(resp, err); }
    srch_ctx *s = calloc(1, sizeof *s);
    if (!s) { sq_free(sq); bson_free(&user); free(r); json_free(d); return -ENOMEM; }
    s->q = sq;
    s->limit = r->limit;
    s->count = sq && !r->have_cursor;   /* simple mode keeps scanning to count; totals/histogram only on page 1 */
    s->total = -1;
    if (s->count) s->total = 0;
    if (!r->have_cursor && r->hn) {
        s->hn = r->hn;
        s->hfrom = r->from;
        s->hstep = (r->to - r->from + r->hn - 1) / r->hn;
    }
    schema_registry_maybe_reload();   /* M15 D69 (crew-2): once per search response */
    rc = search_run(req, resp, r, sq, &user, s);   /* r->cats point into d: free d only after the run */
    json_free(d);
    if (rc == 0) rc = search_tail(&s->ev.out, s);
    ac_scratch_free(s->sc);
    sq_free(sq);
    bson_free(&user);
    free(r);
    buf_t out = s->ev.out;
    free(s);
    if (rc != 0) { buf_free(&out); return rc < 0 ? rc : 0; }   /* rc 1: resp already filled */
    return send_buf(resp, 200, &out);
}

/* ------------------------------------------------------------------ wiring */

/* Drop an index made redundant by a compound that has it as a strict prefix. IndexNotFound = already gone. */
static int drop_index(mongo_conn *c, const char *coll, const char *name) {
    bson_t cmd;
    buf_t rep = { 0 };
    bson_init(&cmd);
    bson_append_cstr(&cmd, "dropIndexes", coll);
    bson_append_cstr(&cmd, "index", name);
    int rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(c, &cmd, &rep);
    if (rc == 0) siem_log("dropped redundant index %s.%s", coll, name);
    else if (rc == -EIO && mongo_last_code(c) == 27) rc = 0;
    else siem_log("drop index %s.%s: %s (%s)", coll, name, strerror(-rc), mongo_last_error(c));
    bson_free(&cmd);
    buf_free(&rep);
    return rc;
}

/* Builds can take a while on a big events collection: each call is bounded by the connection timeout and the build
 * goes on server-side; failures are logged and the first one returned so the caller retries on its next connect.
 * `drop` names the older index this one supersedes; it is dropped only once this one exists. */
int api_ensure_indexes(mongo_conn *c) {
    struct { const char *coll, *name, *k[3]; int d[3]; const char *drop; int pending; } specs[] = {
        { "events", "received_id", { "received_at", "_id" }, { -1, -1 }, "received_at", 0 },
        { "events", "category_received_id", { "category", "received_at", "_id" }, { 1, -1, -1 }, "category_received", 0 },
        { "events", "webhook_received_id", { "webhook_id", "received_at", "_id" }, { 1, -1, -1 }, "webhook_received", 0 },
        { "alerts", "notify_matched", { "notify", "matched_at" }, { 1, -1 }, NULL, 0 },
        { "alerts", "matched", { "matched_at" }, { -1 }, NULL, 0 },                       /* D39: bulk delete by time */
        { "alerts", "rule_matched", { "rule_id", "matched_at" }, { 1, -1 }, "category_matched", 0 },   /* D48 */
        { "alerts", "status_rule_matched", { "status", "rule_id", "matched_at" }, { 1, 1, -1 }, NULL, 0 },   /* D55 open list/groups */
        { "alerts", "email_pending", { "email_state", "matched_at" }, { 1, 1 }, NULL, 1 },   /* D62: mailer queue, partial on pending */
    };
    int first = token_index_ensure(c);
    int wrc = mongo_is_open(c) ? api_ensure_nginx_webhook(c) : 0;   /* D72: if it fails, api_worker_tick goes on retrying it */
    if (!first) first = wrc;
    if (!mongo_is_open(c)) return first ? first : -EPIPE;
    for (size_t i = 0; i < SIEM_ARRAY_LEN(specs); i++) {
        bson_t k;
        bson_init(&k);
        for (int j = 0; j < 3 && specs[i].k[j]; j++) bson_append_int32(&k, specs[i].k[j], specs[i].d[j]);
        int rc = bson_finish(&k);
        bson_t pf;   /* D62: partialFilterExpression {email_state:"pending"} */
        bson_init(&pf);
        bson_append_cstr(&pf, "email_state", "pending");
        if (rc == 0) rc = bson_finish(&pf);
        if (rc == 0) rc = mongo_create_index_partial(c, specs[i].coll, &k, specs[i].name, 0,
                                                     specs[i].pending ? &pf : NULL);
        bson_free(&pf);
        bson_free(&k);
        if (rc == 0 && specs[i].drop) rc = drop_index(c, specs[i].coll, specs[i].drop);
        else if (rc != 0) siem_log("index %s.%s: %s (%s)", specs[i].coll, specs[i].name, strerror(-rc),
                                   mongo_last_error(c));
        if (rc != 0 && !first) first = rc;
        if (rc != 0 && !mongo_is_open(c)) return first;   /* timed out mid-build: the build continues, retry later */
    }
    /* D57: TTL on alerts.closure.closed_at (replaces M10's plain closed_at index): create, or drop + create to convert / change N. */
    int rc = alerts_ttl_ensure(c, alerts_retention_days());
    if (rc != 0 && !first) first = rc;
    if (mongo_is_open(c)) {   /* M15 D69 (crew-2): schema-derived partial indexes on endpoint events */
        rc = proctree_ensure_indexes(c, "events");
        if (rc != 0 && !first) first = rc;
    }
    return first;
}

void api_register(void) {
    struct { int m; const char *p; int f; http_handler h; } routes[] = {
        { HTTP_POST,   "/api/login",     0,                          h_login },
        { HTTP_POST,   "/api/logout",    ROUTE_AUTH,                 h_logout },
        { HTTP_GET,    "/api/proctree",  ROUTE_AUTH,                 proctree_api },   /* M15 D69: crew-2 */
        { HTTP_GET,    "/api/webhooks",  ROUTE_AUTH,                 h_webhook_list },
        { HTTP_POST,   "/api/webhooks",  ROUTE_AUTH,                 h_webhook_create },
        { HTTP_DELETE, "/api/webhooks/", ROUTE_AUTH | ROUTE_PREFIX,  h_webhook_delete },
        { HTTP_PATCH,  "/api/webhooks/", ROUTE_AUTH | ROUTE_PREFIX,  h_webhook_patch },   /* M13 */
        { HTTP_GET,    "/api/notify/status", ROUTE_AUTH,             notify_status },     /* M13: crew-1 notify.c */
        { HTTP_POST,   "/api/notify/test", ROUTE_AUTH,               notify_test },
        { HTTP_GET,    "/api/events",    ROUTE_AUTH,                 h_events },
        { HTTP_GET,    "/api/events/",   ROUTE_AUTH | ROUTE_PREFIX,  h_event_get },
        { HTTP_GET,    "/api/rules",     ROUTE_AUTH,                 h_rule_list },
        { HTTP_POST,   "/api/rules",     ROUTE_AUTH,                 h_rule_create },
        { HTTP_DELETE, "/api/rules/",    ROUTE_AUTH | ROUTE_PREFIX,  h_rule_delete },
        { HTTP_PUT,    "/api/rules/",    ROUTE_AUTH | ROUTE_PREFIX,  h_rule_update },
        { HTTP_POST,   "/api/search",    ROUTE_AUTH,                 h_search },
        { HTTP_GET,    "/api/alerts",    ROUTE_AUTH,                 h_alerts },
        { HTTP_POST,   "/api/alerts/delete", ROUTE_AUTH,             alerts_delete_bulk },
        { HTTP_POST,   "/api/alerts/close", ROUTE_AUTH,              alerts_close_bulk },   /* exact beats the prefix below */
        { HTTP_GET,    "/api/archive/policy", ROUTE_AUTH,         alerts_archive_policy },   /* D57 */
        { HTTP_POST,   "/api/alerts/",   ROUTE_AUTH | ROUTE_PREFIX,  alerts_close_one },    /* /api/alerts/{id}/close */
        { HTTP_GET,    "/api/alerts/groups", ROUTE_AUTH,             alerts_groups },
        { HTTP_GET,    "/api/alerts/",   ROUTE_AUTH | ROUTE_PREFIX,  h_alert_one },   /* D66; exact /groups wins */
        { HTTP_DELETE, "/api/alerts/",   ROUTE_AUTH | ROUTE_PREFIX,  alerts_delete_one },
        { HTTP_GET,    "/api/queries",   ROUTE_AUTH,                 savedq_list },
        { HTTP_POST,   "/api/queries",   ROUTE_AUTH,                 savedq_create },
        { HTTP_DELETE, "/api/queries/",  ROUTE_AUTH | ROUTE_PREFIX,  savedq_delete },
    };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(routes); i++) {
        int rc = router_add(routes[i].m, routes[i].p, routes[i].f, routes[i].h);
        if (rc != 0) siem_log("router_add %s failed: %s", routes[i].p, strerror(-rc));
    }
}
