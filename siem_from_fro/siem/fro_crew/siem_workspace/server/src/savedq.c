/* savedq.c — saved queries API (M5, PLAN.md "API contract (M5)"). OWNER: crew-1.
 * Error/503/JSON conventions mirror api.c; its helpers are static there, so the few needed are copied here. */
#include "savedq.h"
#include "bson.h"
#include "mongo.h"
#include "net.h"
#include "rules.h"
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

#define COLL       "saved_queries"
#define BODY_MAX   65536            /* q 4096 B can take ~6x that escaped as \uXXXX */
#define LIST_LIMIT 200
#define MS_MAX     4000000000000000LL   /* same ceiling as api.c ms_from_json */

static _Atomic int g_indexed;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int bad_request(http_resp *resp, const char *msg) { return resp_error(resp, 400, "bad_request", msg); }
static int not_found(http_resp *resp) { return resp_error(resp, 404, "not_found", "not found"); }
static int db_down(http_resp *resp) { return resp_error(resp, 503, "db_unavailable", "database unavailable"); }

static int db_ready(const http_req *req, http_resp *resp) {
    mongo_conn *c = req->db;
    if (!c) { db_down(resp); return 0; }
    if (!mongo_is_open(c)) {
        int rc = mongo_reconnect(c);
        if (rc != 0) { siem_log("mongo_reconnect failed: %s", strerror(-rc)); db_down(resp); return 0; }
    }
    return 1;
}

static int db_error(const http_req *req, http_resp *resp, const char *op, int rc) {
    if (rc == -ENOMEM) return -ENOMEM;
    siem_log("mongo %s failed: %s (%s)", op, strerror(-rc), mongo_last_error(req->db));
    if (rc == -EPIPE || rc == -ECONNRESET || rc == -ETIMEDOUT || rc == -EPROTO || rc == -ECONNREFUSED || !mongo_is_open(req->db))
        return db_down(resp);
    return resp_error(resp, 500, "internal", "internal error");
}

static int append_i64(buf_t *b, int64_t v) {
    char t[24];
    int n = snprintf(t, sizeof t, "%lld", (long long)v);
    if (n < 0 || (size_t)n >= sizeof t) return -EINVAL;
    return buf_append(b, t, (size_t)n);
}

/* ------------------------------------------------------------------ validation */

/* Integer-valued JSON number in [lo, hi]; the range test comes first so the cast is defined (NaN fails it). */
static int get_int(const json_val *v, int64_t lo, int64_t hi, int64_t *out) {
    double x;
    if (json_get_num(v, &x) != 0 || !(x >= (double)lo && x <= (double)hi) || x != (double)(int64_t)x) return -EINVAL;
    *out = (int64_t)x;
    return 0;
}

static const char *range_parse(const json_val *r, savedq_def *o) {
    if (json_typeof(r) != JSON_OBJ) return "invalid range";
    str_t type = { "", 0 };
    const json_val *ms = NULL, *from = NULL, *to = NULL;
    for (size_t i = 0; i < json_obj_len(r); i++) {
        const json_val *m = json_obj_at(r, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "type")) { if (json_get_str(m, &type) != 0) return "invalid range type"; }
        else if (str_eq(k, "ms")) ms = m;
        else if (str_eq(k, "from")) from = m;
        else if (str_eq(k, "to")) to = m;
        else return "unknown field in range";
    }
    o->relative = str_eq(type, "relative");
    if (o->relative) {
        if (from || to || get_int(ms, 60000, 31536000000LL, &o->ms) != 0) return "relative range needs ms 60000..31536000000";
    } else if (str_eq(type, "absolute")) {
        if (ms || get_int(from, 0, MS_MAX, &o->from) != 0 || get_int(to, 0, MS_MAX, &o->to) != 0 || o->from >= o->to)
            return "absolute range needs from < to";
    } else return "invalid range type";
    return NULL;
}

const char *savedq_parse(const json_val *root, savedq_def *o) {
    memset(o, 0, sizeof *o);
    if (!root || json_typeof(root) != JSON_OBJ) return "expected JSON object";
    int have_name = 0, have_mode = 0, have_q = 0, have_range = 0;
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        if (str_eq(k, "name")) {
            if (json_get_str(m, &o->name) != 0 || o->name.n < 1 || o->name.n > 128 || memchr(o->name.p, 0, o->name.n))
                return "name must be 1-128 bytes";
            have_name = 1;
        } else if (str_eq(k, "mode")) {
            if (json_get_str(m, &o->mode) != 0 || !(str_eq(o->mode, "simple") || str_eq(o->mode, "nosql")))
                return "mode must be simple or nosql";
            have_mode = 1;
        } else if (str_eq(k, "q")) {
            if (json_get_str(m, &o->q) != 0 || o->q.n > 4096 || (o->q.n && memchr(o->q.p, 0, o->q.n)))
                return "q must be a string of at most 4096 bytes";
            have_q = 1;
        } else if (str_eq(k, "sort")) {
            if (json_get_str(m, &o->sort) != 0 || !(str_eq(o->sort, "desc") || str_eq(o->sort, "asc")))
                return "sort must be desc or asc";
        } else if (str_eq(k, "categories")) {
            size_t n = json_arr_len(m);
            if (json_typeof(m) != JSON_ARR || n > 5) return "invalid categories";
            for (size_t j = 0; j < n; j++)
                if (json_get_str(json_arr_at(m, j), &o->cats[j]) != 0 || !rules_cat_bit(o->cats[j].p, o->cats[j].n))
                    return "invalid categories";
            o->ncats = (int)n;
        } else if (str_eq(k, "webhooks")) {
            size_t n = json_arr_len(m);
            if (json_typeof(m) != JSON_ARR || n > SAVEDQ_WH_MAX) return "invalid webhooks";
            for (size_t j = 0; j < n; j++) {
                str_t s;
                if (json_get_str(json_arr_at(m, j), &s) != 0 || s.n != 24 || bson_oid_from_hex(s.p, s.n, o->wh[j]) != 0)
                    return "invalid webhooks";
            }
            o->nwh = (int)n;
        } else if (str_eq(k, "range")) {
            const char *why = range_parse(m, o);
            if (why) return why;
            have_range = 1;
        } else return "unknown field";
    }
    if (!have_name || !have_mode || !have_q || !have_range) return "name, mode, q and range are required";
    return NULL;
}

/* ------------------------------------------------------------------ handlers */

int savedq_create(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    if (req->body_len == 0 || req->body_len > BODY_MAX) return bad_request(resp, "invalid body");
    json_doc *d = NULL;
    if (json_parse((const char *)req->body, req->body_len, &d) != 0) return bad_request(resp, "invalid JSON");
    savedq_def q;
    const char *why = savedq_parse(json_root(d), &q);
    if (why) { json_free(d); return bad_request(resp, why); }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    int rc;
    if (!atomic_load(&g_indexed)) {   /* lazily, once per process: the index only speeds up the list sort */
        bson_t k;
        bson_init(&k);
        bson_append_int32(&k, "created_at", -1);
        rc = bson_finish(&k);
        if (rc == 0) rc = mongo_create_index(req->db, COLL, &k, "created_at", 0);
        bson_free(&k);
        if (rc == 0) atomic_store(&g_indexed, 1);
        else siem_log("savedq: index creation failed: %s (%s)", strerror(-rc), mongo_last_error(req->db));
    }
    uint8_t oid[12];
    if (bson_oid_generate(oid) != 0) { json_free(d); return -EIO; }
    bson_t doc;
    bson_init(&doc);
    bson_append_oid(&doc, "_id", oid);
    bson_append_utf8(&doc, "name", q.name.p, q.name.n);
    bson_append_utf8(&doc, "mode", q.mode.p, q.mode.n);
    bson_append_utf8(&doc, "q", q.q.p, q.q.n);
    if (q.sort.n) bson_append_utf8(&doc, "sort", q.sort.p, q.sort.n);
    char key[12];
    bson_append_array_begin(&doc, "categories");
    for (int i = 0; i < q.ncats; i++) { snprintf(key, sizeof key, "%d", i); bson_append_utf8(&doc, key, q.cats[i].p, q.cats[i].n); }
    bson_append_array_end(&doc);
    bson_append_array_begin(&doc, "webhooks");
    for (int i = 0; i < q.nwh; i++) { snprintf(key, sizeof key, "%d", i); bson_append_oid(&doc, key, q.wh[i]); }
    bson_append_array_end(&doc);
    bson_append_doc_begin(&doc, "range");
    bson_append_cstr(&doc, "type", q.relative ? "relative" : "absolute");
    if (q.relative) bson_append_int64(&doc, "ms", q.ms);
    else { bson_append_int64(&doc, "from", q.from); bson_append_int64(&doc, "to", q.to); }
    bson_append_doc_end(&doc);
    bson_append_datetime(&doc, "created_at", now_ms());
    rc = bson_finish(&doc);
    if (rc == 0) rc = mongo_insert_one(req->db, COLL, &doc);
    bson_free(&doc);
    json_free(d);
    if (rc != 0) return db_error(req, resp, "insert saved query", rc);
    char hex[25], out[64];
    bson_oid_to_hex(oid, hex);
    int n = snprintf(out, sizeof out, "{\"id\":\"%s\"}", hex);
    return resp_json(resp, 201, out, (size_t)n);
}

/* BSON array of strings (or ObjectIds as hex when oids) → JSON array. Other element types are skipped. */
static int arr_out(buf_t *b, const uint8_t *a, size_t n, int oids) {
    bson_iter it;
    int rc = buf_append_byte(b, '['), first = 1;
    if (!rc && a && bson_iter_init(&it, a, n) == 0)
        while (!rc && bson_iter_next(&it) > 0) {
            str_t s;
            const uint8_t *oid;
            char hex[25];
            if (oids) { if (bson_iter_oid(&it, &oid) != 0) continue; bson_oid_to_hex(oid, hex); s = (str_t){ hex, 24 }; }
            else if (bson_iter_utf8(&it, &s) != 0) continue;
            if (!first) rc = buf_append_byte(b, ',');
            first = 0;
            if (!rc) rc = json_write_str(b, s.p, s.n);
        }
    return rc ? rc : buf_append_byte(b, ']');
}

/* range subdoc ({type, ms} or {type, from, to}) → JSON object, string and int64 fields only. */
static int range_out(buf_t *b, const uint8_t *r, size_t n) {
    bson_iter it;
    int rc = buf_append_byte(b, '{'), first = 1;
    if (!rc && r && bson_iter_init(&it, r, n) == 0)
        while (!rc && bson_iter_next(&it) > 0) {
            str_t s;
            int64_t v = 0;
            int is_s = bson_iter_utf8(&it, &s) == 0;
            if (!is_s && bson_iter_int64(&it, &v) != 0) continue;
            if (!first) rc = buf_append_byte(b, ',');
            first = 0;
            if (!rc) rc = json_write_str(b, it.key, strlen(it.key));
            if (!rc) rc = buf_append_byte(b, ':');
            if (!rc) rc = is_s ? json_write_str(b, s.p, s.n) : append_i64(b, v);
        }
    return rc ? rc : buf_append_byte(b, '}');
}

typedef struct { buf_t out; int n, err; } list_ctx;

static int list_cb(const uint8_t *doc, size_t len, void *ud) {
    list_ctx *c = ud;
    bson_iter it;
    str_t name = { "", 0 }, mode = { "", 0 }, q = { "", 0 }, sort = { "", 0 };
    const uint8_t *oid = NULL, *cats = NULL, *whs = NULL, *range = NULL;
    size_t catn = 0, whn = 0, rangen = 0;
    int64_t created = 0;
    if (bson_iter_init(&it, doc, len) != 0) { c->err = -EBADMSG; return 1; }
    int r;
    while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_oid(&it, &oid);
        else if (!strcmp(it.key, "name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "mode")) (void)bson_iter_utf8(&it, &mode);
        else if (!strcmp(it.key, "q")) (void)bson_iter_utf8(&it, &q);
        else if (!strcmp(it.key, "sort")) (void)bson_iter_utf8(&it, &sort);
        else if (!strcmp(it.key, "categories")) (void)bson_iter_doc(&it, &cats, &catn);
        else if (!strcmp(it.key, "webhooks")) (void)bson_iter_doc(&it, &whs, &whn);
        else if (!strcmp(it.key, "range")) (void)bson_iter_doc(&it, &range, &rangen);
        else if (!strcmp(it.key, "created_at")) (void)bson_iter_datetime(&it, &created);
    }
    if (r < 0 || !oid) { c->err = -EBADMSG; return 1; }
    char hex[25];
    bson_oid_to_hex(oid, hex);
    buf_t *b = &c->out;
    int rc = c->n++ ? buf_append_byte(b, ',') : 0;
    if (!rc) rc = buf_append_str(b, "{\"id\":\"");
    if (!rc) rc = buf_append_str(b, hex);
    if (!rc) rc = buf_append_str(b, "\",\"name\":");
    if (!rc) rc = json_write_str(b, name.p, name.n);
    if (!rc) rc = buf_append_str(b, ",\"mode\":");
    if (!rc) rc = json_write_str(b, mode.p, mode.n);
    if (!rc) rc = buf_append_str(b, ",\"q\":");
    if (!rc) rc = json_write_str(b, q.p, q.n);
    if (!rc && sort.n) rc = buf_append_str(b, ",\"sort\":");
    if (!rc && sort.n) rc = json_write_str(b, sort.p, sort.n);
    if (!rc) rc = buf_append_str(b, ",\"categories\":");
    if (!rc) rc = arr_out(b, cats, catn, 0);
    if (!rc) rc = buf_append_str(b, ",\"webhooks\":");
    if (!rc) rc = arr_out(b, whs, whn, 1);
    if (!rc) rc = buf_append_str(b, ",\"range\":");
    if (!rc) rc = range_out(b, range, rangen);
    if (!rc) rc = buf_append_str(b, ",\"created_at\":");
    if (!rc) rc = append_i64(b, created);
    if (!rc) rc = buf_append_byte(b, '}');
    if (rc) { c->err = rc; return 1; }
    return 0;
}

int savedq_list(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    if (!db_ready(req, resp)) return 0;
    list_ctx c = { { 0 }, 0, 0 };
    bson_t sort;
    bson_init(&sort);
    bson_append_int32(&sort, "created_at", -1);
    int rc = bson_finish(&sort);
    if (rc == 0) rc = buf_append_byte(&c.out, '[');
    if (rc == 0) rc = mongo_find(req->db, COLL, NULL, &sort, LIST_LIMIT, list_cb, &c);
    bson_free(&sort);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0) rc = buf_append_byte(&c.out, ']');
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, COLL, rc);
    }
    rc = resp_json(resp, 200, (const char *)c.out.p, c.out.len);
    buf_free(&c.out);
    return rc;
}

int savedq_delete(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/queries/";
    if (req->query.n || req->path.n <= sizeof P - 1) return not_found(resp);
    uint8_t oid[12];
    if (bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0) return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_delete_one(req->db, COLL, &f);
    bson_free(&f);
    if (rc == -ENOENT) return not_found(resp);
    if (rc != 0) return db_error(req, resp, "delete saved query", rc);
    resp->status = 204;
    return 0;
}
