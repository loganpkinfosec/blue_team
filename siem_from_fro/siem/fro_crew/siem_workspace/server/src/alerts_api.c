/* alerts_api.c — alert deletion (M6-D), groups by rule (D48), closure + archive (M10, D52-D55).
 * Error/503 conventions mirror savedq.c (api.c's helpers are static). */
#include "alerts_api.h"
#include "bson.h"
#include "mongo.h"
#include "net.h"
#include <stdio.h>
#include <time.h>

#define COLL     "alerts"
#define BODY_MAX 8192                 /* 256 rule ids ≈ 6.9 KB */
#define GROUPS_MS 15000               /* aggregate maxTimeMS */
#define MS_MAX   4000000000000000LL   /* same ceiling as api.c ms_from_json */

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

/* Integer-valued JSON number in [0, MS_MAX]; range test first so the cast is defined (NaN fails it). */
static int get_ms(const json_val *v, int64_t *out) {
    double x;
    if (json_get_num(v, &x) != 0 || !(x >= 0 && x <= (double)MS_MAX) || x != (double)(int64_t)x) return -EINVAL;
    *out = (int64_t)x;
    return 0;
}

/* Decimal ms in [0, MS_MAX], 1..16 digits. */
static int parse_ms(str_t v, int64_t *out) {
    int64_t x = 0;
    if (v.n < 1 || v.n > 16) return -EINVAL;
    for (size_t j = 0; j < v.n; j++) {
        if (v.p[j] < '0' || v.p[j] > '9') return -EINVAL;
        x = x * 10 + (v.p[j] - '0');
    }
    if (x > MS_MAX) return -EINVAL;
    *out = x;
    return 0;
}

static void append_open(bson_t *f) {   /* D52: a missing status is open */
    bson_append_doc_begin(f, "status");
    bson_append_cstr(f, "$ne", "closed");
    bson_append_doc_end(f);
}

static void append_in(bson_t *f, const char *key, const uint8_t (*ids)[12], int n) {
    bson_append_doc_begin(f, key);
    bson_append_array_begin(f, "$in");
    for (int i = 0; i < n; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_oid(f, k, ids[i]); }
    bson_append_array_end(f);
    bson_append_doc_end(f);
}

static const char *const KINDS[] = { "analyst", "ai", NULL };
static const char *const DISPS[] = { "true_positive", "false_positive", "benign", "duplicate", "test", "other", NULL };
static const char *const SEVS[] = { "informational", "low", "medium", "high", "critical", NULL };

static int in_set(str_t v, const char *const *set) {
    for (; *set; set++) if (str_eq(v, *set)) return 1;
    return 0;
}

/* 1 = *d holds the parsed body; else the handler's return value (response set, nothing to free). */
static int read_body(const http_req *req, http_resp *resp, size_t max, json_doc **d) {
    *d = NULL;
    if (req->body_len == 0 || req->body_len > max) return bad_request(resp, "invalid body");
    if (json_parse((const char *)req->body, req->body_len, d) != 0) { *d = NULL; return bad_request(resp, "invalid JSON"); }
    return 1;
}

/* D39: mongo.c drops the conn on socket timeout, but the server keeps writing. */
static int timed_out(http_resp *resp, int del) {
    static const char D[] = "{\"error\":\"timeout\",\"detail\":\"delete may still be running; reload\"}";
    static const char C[] = "{\"error\":\"timeout\",\"detail\":\"close may still be running; reload\"}";
    siem_log("mongo %s alerts timed out", del ? "delete" : "close");
    return del ? resp_json(resp, 504, D, sizeof D - 1) : resp_json(resp, 504, C, sizeof C - 1);
}

static int found_cb(const uint8_t *doc, size_t len, void *ud) { (void)doc; (void)len; *(int *)ud = 1; return 1; }

/* A write filtered on status≠closed matched nothing: 409 if the alert exists (so it is closed, D53), else 404. */
static int closed_or_missing(const http_req *req, http_resp *resp, const uint8_t oid[12]) {
    bson_t f;
    int found = 0;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_find(req->db, COLL, &f, NULL, 1, found_cb, &found);
    bson_free(&f);
    if (rc != 0) return db_error(req, resp, "find alert", rc);
    if (found) return resp_error(resp, 409, "already_closed", "alert is closed; archived alerts cannot be changed");
    return not_found(resp);
}

const char *alerts_del_parse(const json_val *root, alerts_del_def *o) {
    memset(o, 0, sizeof *o);
    if (!root || json_typeof(root) != JSON_OBJ) return "expected JSON object";
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        int w = str_eq(k, "webhooks");   /* M13: the open hit alerts of these webhooks; XOR rules */
        if (w || str_eq(k, "rules")) {
            const char *msg = w ? "webhooks must be 1-256 webhook ids" : "rules must be 1-256 rule ids";
            size_t n = json_arr_len(m);
            if (o->nrules) return "need only one of rules or webhooks";
            if (json_typeof(m) != JSON_ARR || n < 1 || n > ALERTS_RULES_MAX) return msg;
            for (size_t j = 0; j < n; j++) {
                str_t s;
                if (json_get_str(json_arr_at(m, j), &s) != 0 || bson_oid_from_hex(s.p, s.n, o->rules[j]) != 0)
                    return msg;
            }
            o->nrules = (int)n;
            o->by_webhook = w;
        } else if (str_eq(k, "from")) {
            if (get_ms(m, &o->from) != 0) return "invalid from";
            o->have_from = 1;
        } else if (str_eq(k, "to")) {
            if (get_ms(m, &o->to) != 0) return "invalid to";
            o->have_to = 1;
        } else return "unknown field";
    }
    if (!o->nrules && !o->have_from && !o->have_to) return "need rules, webhooks, from or to";
    if (o->have_from && o->have_to && o->from >= o->to) return "from must be < to";
    return NULL;
}

int alerts_delete_one(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/alerts/";
    if (req->query.n || req->path.n <= sizeof P - 1) return not_found(resp);
    uint8_t oid[12];
    if (bson_oid_from_hex(req->path.p + sizeof P - 1, req->path.n - (sizeof P - 1), oid) != 0) return bad_request(resp, "invalid id");
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    append_open(&f);
    int rc = bson_finish(&f);
    if (rc == 0) rc = mongo_delete_one(req->db, COLL, &f);
    bson_free(&f);
    if (rc == -ENOENT) return closed_or_missing(req, resp, oid);
    if (rc != 0) return db_error(req, resp, "delete alert", rc);
    resp->status = 204;
    return 0;
}

int alerts_delete_bulk(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    json_doc *d;
    int rc = read_body(req, resp, BODY_MAX, &d);
    if (rc != 1) return rc;
    alerts_del_def q;
    const char *why = alerts_del_parse(json_root(d), &q);
    json_free(d);
    if (why) return bad_request(resp, why);
    if (!db_ready(req, resp)) return 0;
    bson_t f;
    bson_init(&f);
    append_open(&f);   /* D53 */
    if (q.nrules) append_in(&f, q.by_webhook ? "webhook_id" : "rule_id", (const uint8_t (*)[12])q.rules, q.nrules);
    if (q.by_webhook) bson_append_cstr(&f, "kind", "hit");   /* M13 */
    if (q.have_from || q.have_to) {
        bson_append_doc_begin(&f, "matched_at");
        if (q.have_from) bson_append_datetime(&f, "$gte", q.from);
        if (q.have_to) bson_append_datetime(&f, "$lte", q.to);
        bson_append_doc_end(&f);
    }
    int64_t n = 0;
    rc = bson_finish(&f);
    if (rc == 0) rc = mongo_delete_many(req->db, COLL, &f, &n);
    bson_free(&f);
    if (rc == -ETIMEDOUT) return timed_out(resp, 1);
    if (rc != 0) return db_error(req, resp, "delete alerts", rc);
    char out[48];
    int len = snprintf(out, sizeof out, "{\"deleted\":%lld}", (long long)n);
    if (len < 0 || (size_t)len >= sizeof out) return -EINVAL;
    return resp_json(resp, 200, out, (size_t)len);
}

int alerts_parse_ids(const char *s, size_t n, uint8_t (*out)[12], int max) {
    int k = 0;
    for (size_t i = 0; i <= n; ) {
        size_t e = i;
        while (e < n && s[e] != ',') e++;
        if (k == max || bson_oid_from_hex(s + i, e - i, out[k]) != 0) return -EINVAL;
        k++;
        i = e + 1;
    }
    return k;
}

/* query: [from=<ms>] [to=<ms>], each at most once, from < to. 0 ok, -EINVAL bad. */
static int parse_range(str_t q, int64_t r[2], int have[2]) {
    have[0] = have[1] = 0;
    for (size_t i = 0; i < q.n; ) {
        size_t e = i;
        while (e < q.n && q.p[e] != '&') e++;
        const char *s = q.p + i;
        size_t n = e - i, v = n > 5 && !memcmp(s, "from=", 5) ? 5 : n > 3 && !memcmp(s, "to=", 3) ? 3 : 0;
        int w = v == 3;
        if (!v || have[w] || parse_ms((str_t){ s + v, n - v }, &r[w]) != 0) return -EINVAL;
        have[w] = 1;
        i = e + 1;
    }
    return have[0] && have[1] && r[0] >= r[1] ? -EINVAL : 0;
}

/* M13: a group's _id is {k:"rule"|"hit", id:<rule_id|webhook_id>}. JSON (Fro's shape):
 * {"kind","rule_id"|null,"rule_name","webhook_id"|null,"webhook_name"|null,"count","last"}. rule_name is the rule's
 * current name (snapshot fallback; "Endpoint hit" for hit groups), webhook_name the webhook's current name. */
int alerts_group_json(buf_t *out, int first, const uint8_t *doc, size_t len) {
    bson_iter it, gi;
    const uint8_t *rid = NULL, *g = NULL;
    size_t gn = 0;
    str_t name = { "", 0 }, wname = { "Endpoint hit", 12 }, kind = { "", 0 };
    int64_t count = -1, last = 0;
    int r = bson_iter_init(&it, doc, len);
    if (r == 0) while ((r = bson_iter_next(&it)) > 0) {
        if (!strcmp(it.key, "_id")) (void)bson_iter_doc(&it, &g, &gn);
        else if (!strcmp(it.key, "rule_name")) (void)bson_iter_utf8(&it, &name);
        else if (!strcmp(it.key, "webhook_name")) (void)bson_iter_utf8(&it, &wname);
        else if (!strcmp(it.key, "count")) (void)bson_iter_as_int64(&it, &count);
        else if (!strcmp(it.key, "last")) (void)bson_iter_datetime(&it, &last);
    }
    if (r < 0 || !g || count < 0) return -EBADMSG;
    r = bson_iter_init(&gi, g, gn);
    if (r == 0) while ((r = bson_iter_next(&gi)) > 0) {
        if (!strcmp(gi.key, "k")) (void)bson_iter_utf8(&gi, &kind);
        else if (!strcmp(gi.key, "id")) (void)bson_iter_oid(&gi, &rid);
    }
    int hit = str_eq(kind, "hit");
    if (r < 0 || !rid || (!hit && !str_eq(kind, "rule"))) return -EBADMSG;
    char h[25], t[64];
    bson_oid_to_hex(rid, h);
    int rc = buf_append_str(out, first ? "{" : ",{");
    if (!rc) rc = buf_append_str(out, hit ? "\"kind\":\"hit\",\"rule_id\":null" : "\"kind\":\"rule\",\"rule_id\":\"");
    if (!rc && !hit) rc = buf_append_str(out, h);
    if (!rc) rc = buf_append_str(out, hit ? ",\"rule_name\":" : "\",\"rule_name\":");
    if (!rc) rc = hit && !name.n ? buf_append_str(out, "\"Endpoint hit\"") : json_write_str(out, name.p, name.n);
    if (!rc && hit) {
        rc = buf_append_str(out, ",\"webhook_id\":\"");
        if (!rc) rc = buf_append_str(out, h);
        if (!rc) rc = buf_append_str(out, "\",\"webhook_name\":");
        if (!rc) rc = json_write_str(out, wname.p, wname.n);
    } else if (!rc) rc = buf_append_str(out, ",\"webhook_id\":null,\"webhook_name\":null");
    int tn = snprintf(t, sizeof t, ",\"count\":%lld,\"last\":%lld}", (long long)count, (long long)last);
    if (!rc) rc = tn < 0 || (size_t)tn >= sizeof t ? -EINVAL : buf_append(out, t, (size_t)tn);
    return rc;
}

typedef struct { buf_t out; int n, err; } grp_ctx;

static int group_cb(const uint8_t *doc, size_t len, void *ud) {
    grp_ctx *c = ud;
    c->err = alerts_group_json(&c->out, c->n++ == 0, doc, len);
    return c->err != 0;
}

/* {$match:{status:{$ne:"closed"}, [matched_at:{$gte,$lte}]}} {$sort:{matched_at:-1}}
 * {$group:{_id:{k:<hit|rule>, id:<webhook_id|rule_id>}, rule_name:{$first}, count:{$sum:1}, last:{$first:"$matched_at"}}}
 * {$lookup rules by _id.id -> rule} {$lookup webhooks by _id.id -> hook}
 * {$set rule_name: hit ? webhook name ?? "Endpoint hit" : rule name ?? snapshot} {$unset [rule,hook]} {$sort:{last:-1}}.
 * Input sorted newest first, so $first is the newest alert's. Open alerts only (D55). Alerts without kind (pre-M13)
 * are rule alerts. */
static void is_hit(bson_t *p, const char *key, const char *expr) {
    bson_append_doc_begin(p, key);
    bson_append_array_begin(p, "$eq"); bson_append_cstr(p, "0", expr); bson_append_cstr(p, "1", "hit"); bson_append_array_end(p);
    bson_append_doc_end(p);
}

static void cond_hit(bson_t *p, const char *key, const char *hit, const char *rule) {
    bson_append_doc_begin(p, key);
    bson_append_array_begin(p, "$cond");
    is_hit(p, "0", "$kind");
    bson_append_cstr(p, "1", hit); bson_append_cstr(p, "2", rule);
    bson_append_array_end(p);
    bson_append_doc_end(p);
}

static void lookup_name(bson_t *p, int k, const char *from, const char *as) {
    char key[4];
    snprintf(key, sizeof key, "%d", k);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$lookup");
    bson_append_cstr(p, "from", from);
    bson_append_cstr(p, "localField", "_id.id");
    bson_append_cstr(p, "foreignField", "_id");
    bson_append_array_begin(p, "pipeline");
    bson_append_doc_begin(p, "0");
    bson_append_doc_begin(p, "$project"); bson_append_int32(p, "_id", 0); bson_append_int32(p, "name", 1); bson_append_doc_end(p);
    bson_append_doc_end(p);
    bson_append_array_end(p);
    bson_append_cstr(p, "as", as);
    bson_append_doc_end(p);
    bson_append_doc_end(p);
}

static void name_or(bson_t *p, const char *key, const char *arr, const char *dflt) {
    bson_append_doc_begin(p, key);
    bson_append_array_begin(p, "$ifNull");
    bson_append_doc_begin(p, "0");
    bson_append_array_begin(p, "$arrayElemAt"); bson_append_cstr(p, "0", arr); bson_append_int32(p, "1", 0); bson_append_array_end(p);
    bson_append_doc_end(p);
    bson_append_cstr(p, "1", dflt);
    bson_append_array_end(p);
    bson_append_doc_end(p);
}

int alerts_build_groups(bson_t *p, const int64_t r[2], const int have[2]) {
    int k = 0;
    char key[4];
    bson_init(p);
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$match");
    append_open(p);
    if (have[0] || have[1]) {
        bson_append_doc_begin(p, "matched_at");
        if (have[0]) bson_append_datetime(p, "$gte", r[0]);
        if (have[1]) bson_append_datetime(p, "$lte", r[1]);
        bson_append_doc_end(p);
    }
    bson_append_doc_end(p); bson_append_doc_end(p);
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$sort"); bson_append_int32(p, "matched_at", -1); bson_append_doc_end(p);
    bson_append_doc_end(p);
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$group");
    bson_append_doc_begin(p, "_id");
    cond_hit(p, "k", "hit", "rule");
    cond_hit(p, "id", "$webhook_id", "$rule_id");
    bson_append_doc_end(p);
    bson_append_doc_begin(p, "rule_name"); bson_append_cstr(p, "$first", "$rule_name"); bson_append_doc_end(p);
    bson_append_doc_begin(p, "count"); bson_append_int32(p, "$sum", 1); bson_append_doc_end(p);
    bson_append_doc_begin(p, "last"); bson_append_cstr(p, "$first", "$matched_at"); bson_append_doc_end(p);
    bson_append_doc_end(p);
    bson_append_doc_end(p);
    /* D51/M13: label = the rule's / webhook's CURRENT name, looked up once per group (not per alert): point reads on
     * the unique _id index. rule_name falls back to the newest alert's snapshot ("Endpoint hit" for hit groups: no rule
     * has a webhook's _id); webhook_name (read for hit groups only) to "Endpoint hit". */
    lookup_name(p, k++, "rules", "rule");
    lookup_name(p, k++, "webhooks", "hook");
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$set");
    name_or(p, "rule_name", "$rule.name", "$rule_name");
    name_or(p, "webhook_name", "$hook.name", "Endpoint hit");
    bson_append_doc_end(p);
    bson_append_doc_end(p);
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_array_begin(p, "$unset"); bson_append_cstr(p, "0", "rule"); bson_append_cstr(p, "1", "hook"); bson_append_array_end(p);
    bson_append_doc_end(p);
    snprintf(key, sizeof key, "%d", k++);
    bson_append_doc_begin(p, key);
    bson_append_doc_begin(p, "$sort"); bson_append_int32(p, "last", -1); bson_append_doc_end(p);
    bson_append_doc_end(p);
    return bson_finish(p);
}

int alerts_groups(const http_req *req, http_resp *resp) {
    int64_t r[2] = { 0, 0 };
    int have[2];
    if (parse_range(req->query, r, have) != 0) return bad_request(resp, "invalid query");
    if (!db_ready(req, resp)) return 0;
    bson_t p;
    grp_ctx c = { { 0 }, 0, 0 };
    int rc = alerts_build_groups(&p, r, have);
    if (rc == 0) rc = buf_append_byte(&c.out, '[');
    if (rc == 0) rc = mongo_aggregate(req->db, COLL, &p, GROUPS_MS, group_cb, &c);
    bson_free(&p);
    if (rc == 0 && c.err) rc = c.err;
    if (rc == 0) rc = buf_append_byte(&c.out, ']');
    if (rc != 0) {
        buf_free(&c.out);
        if (rc == -EBADMSG) return resp_error(resp, 500, "internal", "internal error");
        return db_error(req, resp, "group alerts", rc);
    }
    rc = resp_json(resp, 200, (const char *)c.out.p, c.out.len);
    buf_free(&c.out);
    return rc;
}

/* ------------------------------------------------------------------ M10 closure + archive (D52-D55) */
#define CLOSE_BODY_MAX (512 * 1024)   /* 1000 ids + every closure cap, strings up to 6x as \uXXXX */

/* String of lo..hi bytes without NUL (json_parse already rejected invalid UTF-8 and lone surrogates). */
static int get_text(const json_val *v, size_t lo, size_t hi, str_t *out) {
    if (json_get_str(v, out) != 0 || out->n < lo || out->n > hi || (out->n && memchr(out->p, 0, out->n))) return -EINVAL;
    return 0;
}

const char *alerts_closure_parse(const json_val *o, alerts_closure *c) {
    static const char *const K[] = { "closed_by_kind", "closed_by", "disposition", "reasoning", "severity", "actions_taken",
                                     "iocs", "ticket_ref", "ai_confidence", "closed_at", NULL };
    memset(c, 0, sizeof *c);
    c->conf = -1;
    if (!o) { c->kind = (str_t){ "analyst", 7 }; return NULL; }   /* D63: no closure at all */
    if (json_typeof(o) != JSON_OBJ) return "closure must be a JSON object";
    for (size_t i = 0; i < json_obj_len(o); i++) {
        const json_val *m = json_obj_at(o, i);
        str_t k = { m->key, m->klen };
        int f = 0;
        while (K[f] && !str_eq(k, K[f])) f++;
        if (!K[f]) return "unknown closure field";
        if (c->seen & 1u << f) return "duplicate closure field";
        c->seen |= 1u << f;
        switch (f) {
        case 0: if (get_text(m, 1, 16, &c->kind) || !in_set(c->kind, KINDS)) return "closed_by_kind must be \"analyst\" or \"ai\""; break;
        case 1: if (get_text(m, 1, 128, &c->by)) return "closed_by must be a string of 1-128 bytes"; break;
        case 2:
            if (get_text(m, 1, 32, &c->disp) || !in_set(c->disp, DISPS))
                return "disposition must be one of true_positive, false_positive, benign, duplicate, test, other";
            break;
        case 3: if (get_text(m, 1, 8192, &c->reasoning)) return "reasoning must be a string of 1-8192 bytes"; break;
        case 4:
            if (get_text(m, 1, 32, &c->severity) || !in_set(c->severity, SEVS))
                return "severity must be one of informational, low, medium, high, critical";
            break;
        case 5: if (get_text(m, 0, 4096, &c->actions)) return "actions_taken must be a string of at most 4096 bytes"; break;
        case 6: {
            size_t n = json_arr_len(m);
            if (json_typeof(m) != JSON_ARR || n > ALERTS_IOCS_MAX) return "iocs must be an array of at most 64 strings";
            for (size_t j = 0; j < n; j++)
                if (get_text(json_arr_at(m, j), 1, 512, &c->iocs[j])) return "each ioc must be a string of 1-512 bytes";
            c->niocs = (int)n;
            break;
        }
        case 7: if (get_text(m, 0, 256, &c->ticket)) return "ticket_ref must be a string of at most 256 bytes"; break;
        case 8: {
            double x;
            if (json_get_num(m, &x) != 0 || !(x >= 0 && x <= 100) || x != (double)(int)x) return "ai_confidence must be an integer 0-100";
            c->conf = (int)x;
            break;
        }
        default: return "closed_at is set by the server";
        }
    }
    /* D63: every field optional; an absent closed_by_kind is "analyst", the others are left out of the closure. */
    if (!(c->seen & 1u)) c->kind = (str_t){ "analyst", 7 };
    if (c->conf >= 0 && !str_eq(c->kind, "ai")) return "ai_confidence is only allowed when closed_by_kind is \"ai\"";
    return NULL;
}

const char *alerts_close_parse(const json_val *root, alerts_close_def *o) {
    static const char ONE[] = "need exactly one of ids, rules or webhooks";
    const json_val *cl = NULL;
    int have = 0;
    o->n = o->by_rule = o->by_webhook = 0;
    if (!root || json_typeof(root) != JSON_OBJ) return "expected JSON object";
    for (size_t i = 0; i < json_obj_len(root); i++) {
        const json_val *m = json_obj_at(root, i);
        str_t k = { m->key, m->klen };
        int r = str_eq(k, "rules"), w = str_eq(k, "webhooks");   /* M13: webhooks = their open hit alerts */
        if (r || w || str_eq(k, "ids")) {
            const char *msg = r ? "rules must be 1-256 rule ids" : w ? "webhooks must be 1-256 webhook ids" : "ids must be 1-1000 alert ids";
            size_t n = json_arr_len(m);
            if (have++) return ONE;
            if (json_typeof(m) != JSON_ARR || n < 1 || n > (r || w ? ALERTS_RULES_MAX : ALERTS_CLOSE_IDS_MAX)) return msg;
            for (size_t j = 0; j < n; j++) {
                str_t s;
                if (json_get_str(json_arr_at(m, j), &s) != 0 || bson_oid_from_hex(s.p, s.n, o->ids[j]) != 0) return msg;
            }
            o->n = (int)n;
            o->by_rule = r;
            o->by_webhook = w;
        } else if (str_eq(k, "closure")) {
            if (cl) return "duplicate field";
            cl = m;
        } else return "unknown field";
    }
    if (!have) return ONE;
    return alerts_closure_parse(cl, &o->c);   /* D63: closure optional */
}

int alerts_closure_update(bson_t *u, const alerts_closure *c, int64_t now) {
    bson_init(u);
    bson_append_doc_begin(u, "$set");
    bson_append_cstr(u, "status", "closed");
    bson_append_doc_begin(u, "closure");
    bson_append_utf8(u, "closed_by_kind", c->kind.p, c->kind.n);
    if (c->seen & 1u << 1) bson_append_utf8(u, "closed_by", c->by.p, c->by.n);   /* D63: only what was supplied */
    if (c->seen & 1u << 2) bson_append_utf8(u, "disposition", c->disp.p, c->disp.n);
    if (c->seen & 1u << 3) bson_append_utf8(u, "reasoning", c->reasoning.p, c->reasoning.n);
    if (c->seen & 1u << 4) bson_append_utf8(u, "severity", c->severity.p, c->severity.n);
    if (c->seen & 1u << 5) bson_append_utf8(u, "actions_taken", c->actions.p, c->actions.n);
    if (c->seen & 1u << 6) {
        bson_append_array_begin(u, "iocs");
        for (int i = 0; i < c->niocs; i++) { char k[12]; snprintf(k, sizeof k, "%d", i); bson_append_utf8(u, k, c->iocs[i].p, c->iocs[i].n); }
        bson_append_array_end(u);
    }
    if (c->seen & 1u << 7) bson_append_utf8(u, "ticket_ref", c->ticket.p, c->ticket.n);
    if (c->conf >= 0) bson_append_int32(u, "ai_confidence", c->conf);
    bson_append_datetime(u, "closed_at", now);
    bson_append_doc_end(u);
    bson_append_doc_end(u);
    return bson_finish(u);
}

int alerts_closure_json(buf_t *out, const uint8_t *doc, size_t len) {
    bson_iter it, a;
    int r = bson_iter_init(&it, doc, len), n = 0, rc;
    if (r != 0) return -EBADMSG;
    rc = buf_append_byte(out, '{');
    while (!rc && (r = bson_iter_next(&it)) > 0) {
        str_t s;
        int64_t x;
        const uint8_t *ad;
        size_t al;
        if (n++) rc = buf_append_byte(out, ',');
        if (!rc) rc = json_write_str(out, it.key, strlen(it.key));
        if (!rc) rc = buf_append_byte(out, ':');
        if (rc) break;
        if (it.type == BSON_T_UTF8 && bson_iter_utf8(&it, &s) == 0) rc = json_write_str(out, s.p, s.n);
        else if ((it.type == BSON_T_DATETIME && bson_iter_datetime(&it, &x) == 0) ||
                 ((it.type == BSON_T_INT32 || it.type == BSON_T_INT64) && bson_iter_as_int64(&it, &x) == 0)) {
            char t[24];
            int tn = snprintf(t, sizeof t, "%lld", (long long)x);
            rc = tn < 0 || (size_t)tn >= sizeof t ? -EINVAL : buf_append(out, t, (size_t)tn);
        } else if (it.type == BSON_T_ARRAY && bson_iter_doc(&it, &ad, &al) == 0 && bson_iter_init(&a, ad, al) == 0) {
            int m = 0;
            rc = buf_append_byte(out, '[');
            while (!rc && (r = bson_iter_next(&a)) > 0) {
                if (a.type != BSON_T_UTF8 || bson_iter_utf8(&a, &s) != 0) { rc = -EBADMSG; break; }
                if (m++) rc = buf_append_byte(out, ',');
                if (!rc) rc = json_write_str(out, s.p, s.n);
            }
            if (!rc && r < 0) rc = -EBADMSG;
            if (!rc) rc = buf_append_byte(out, ']');
        } else rc = -EBADMSG;
    }
    if (!rc && r < 0) rc = -EBADMSG;
    if (!rc) rc = buf_append_byte(out, '}');
    return rc;
}

int alerts_email_json(buf_t *out, int have_at, int64_t at_ms, int64_t attempts, str_t err) {
    int rc = 0;
    if (!out || (err.n && !err.p)) return -EINVAL;
    if (have_at && at_ms >= -62135596800000LL && at_ms <= 253402300799999LL) {   /* 0001-01-01 .. 9999-12-31 */
        int64_t ms = at_ms % 1000, s = at_ms / 1000;
        if (ms < 0) { ms += 1000; s--; }
        time_t t = (time_t)s;
        struct tm tm;
        if ((int64_t)t == s && gmtime_r(&t, &tm)) {
            char b[40];
            int n = snprintf(b, sizeof b, ",\"email_at\":\"%04d-%02d-%02dT%02d:%02d:%02d.%03dZ\"", tm.tm_year + 1900,
                             tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, (int)ms);
            rc = n < 0 || (size_t)n >= sizeof b ? -EINVAL : buf_append(out, b, (size_t)n);
        }
    }
    if (!rc && attempts > 0) {
        char b[40];
        int n = snprintf(b, sizeof b, ",\"email_attempts\":%lld", (long long)attempts);
        rc = n < 0 || (size_t)n >= sizeof b ? -EINVAL : buf_append(out, b, (size_t)n);
    }
    if (!rc && err.n) {
        size_t n = err.n;
        if (n > ALERTS_EMAIL_ERR_MAX) {
            n = ALERTS_EMAIL_ERR_MAX;
            while (n > 0 && ((unsigned char)err.p[n] & 0xC0) == 0x80) n--;   /* don't split a code point */
        }
        rc = buf_append_str(out, ",\"email_err\":");
        if (!rc) rc = json_write_str(out, err.p, n);
    }
    return rc;
}

int alerts_list_param(const char *s, size_t n, alerts_list_def *d) {
    static const char *const K[] = { "status=", "disposition=", "closed_by_kind=", "from=", "to=", "kind=", NULL };
    static const char *const AK[] = { "rule", "hit", NULL };
    static const char *const ST[] = { "open", "closed", "all", NULL };
    int f = 0;
    size_t kl = 0;
    for (; K[f]; f++) { kl = strlen(K[f]); if (n > kl && !memcmp(s, K[f], kl)) break; }
    if (!K[f] || d->seen & 1u << f) return -EINVAL;
    d->seen |= 1u << f;
    str_t v = { s + kl, n - kl };
    switch (f) {
    case 0:
        for (d->status = 0; ST[d->status] && !str_eq(v, ST[d->status]); d->status++) {}
        return ST[d->status] ? 0 : -EINVAL;
    case 1: d->disp = v; return in_set(v, DISPS) ? 0 : -EINVAL;
    case 2: d->kind = v; return in_set(v, KINDS) ? 0 : -EINVAL;
    case 5: d->akind = v; return in_set(v, AK) ? 0 : -EINVAL;
    default: return parse_ms(v, &d->r[f - 3]);
    }
}

int alerts_list_filter(bson_t *f, bson_t *sort, const alerts_list_def *d) {
    if (d->status != 1 && (d->seen & ~33u)) return -EINVAL;   /* archive filters need status=closed (kind: any) */
    if ((d->seen & 24u) == 24u && d->r[0] >= d->r[1]) return -EINVAL;
    if (d->status == 0) append_open(f);
    else if (d->status == 1) {
        bson_append_cstr(f, "status", "closed");
        if (d->seen & 2u) bson_append_utf8(f, "closure.disposition", d->disp.p, d->disp.n);
        if (d->seen & 4u) bson_append_utf8(f, "closure.closed_by_kind", d->kind.p, d->kind.n);
        if (d->seen & 24u) {
            bson_append_doc_begin(f, "closure.closed_at");
            if (d->seen & 8u) bson_append_datetime(f, "$gte", d->r[0]);
            if (d->seen & 16u) bson_append_datetime(f, "$lte", d->r[1]);
            bson_append_doc_end(f);
        }
    }
    if (d->seen & 32u) {   /* M13: pre-M13 alerts have no kind and are rule alerts */
        if (str_eq(d->akind, "hit")) bson_append_cstr(f, "kind", "hit");
        else { bson_append_doc_begin(f, "kind"); bson_append_cstr(f, "$ne", "hit"); bson_append_doc_end(f); }
    }
    bson_append_int32(sort, d->status == 1 ? "closure.closed_at" : "matched_at", -1);
    return 0;
}

static int wall_ms(int64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -errno;
    *out = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    return 0;
}

int alerts_close_one(const http_req *req, http_resp *resp) {
    static const char P[] = "/api/alerts/", S[] = "/close";
    const size_t pl = sizeof P - 1, sl = sizeof S - 1;
    uint8_t oid[12];
    if (req->query.n || req->path.n != pl + 24 + sl || memcmp(req->path.p + pl + 24, S, sl) != 0 ||
        bson_oid_from_hex(req->path.p + pl, 24, oid) != 0)
        return not_found(resp);
    json_doc *d;
    int rc = req->body_len ? read_body(req, resp, CLOSE_BODY_MAX, &d) : (d = NULL, 1);   /* D63: no body = no closure */
    if (rc != 1) return rc;
    alerts_closure c;
    const char *why = alerts_closure_parse(d ? json_root(d) : NULL, &c);
    if (why) { json_free(d); return bad_request(resp, why); }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    bson_t f, u;
    int64_t now = 0;
    bson_init(&f);
    bson_append_oid(&f, "_id", oid);
    append_open(&f);   /* D52: atomic, no double close */
    rc = bson_finish(&f);
    if (rc == 0) rc = wall_ms(&now);
    int ru = alerts_closure_update(&u, &c, now);
    json_free(d);
    if (rc == 0) rc = ru;
    if (rc == 0) rc = mongo_update_one(req->db, COLL, &f, &u);
    bson_free(&f);
    bson_free(&u);
    if (rc == -ENOENT) return closed_or_missing(req, resp, oid);
    if (rc != 0) return db_error(req, resp, "close alert", rc);
    static const char OK[] = "{\"closed\":1}";
    return resp_json(resp, 200, OK, sizeof OK - 1);
}

int alerts_close_bulk(const http_req *req, http_resp *resp) {
    if (req->query.n) return bad_request(resp, "unexpected query");
    json_doc *d;
    int rc = req->body_len ? read_body(req, resp, CLOSE_BODY_MAX, &d) : (d = NULL, 1);   /* D63: no body = no closure */
    if (rc != 1) return rc;
    alerts_close_def q;   /* ~13 KB; workers have 1 MiB stacks */
    const char *why = alerts_close_parse(json_root(d), &q);
    if (why) { json_free(d); return bad_request(resp, why); }
    if (!db_ready(req, resp)) { json_free(d); return 0; }
    bson_t f, u, cmd;
    buf_t rep = { 0 };
    int64_t now = 0, n = 0;
    bson_init(&f);
    append_in(&f, q.by_rule ? "rule_id" : q.by_webhook ? "webhook_id" : "_id", (const uint8_t (*)[12])q.ids, q.n);
    if (q.by_webhook) bson_append_cstr(&f, "kind", "hit");   /* M13: not the rule alerts of those webhooks */
    append_open(&f);
    rc = bson_finish(&f);
    if (rc == 0) rc = wall_ms(&now);
    int ru = alerts_closure_update(&u, &q.c, now);
    json_free(d);
    if (rc == 0) rc = ru;
    /* updateMany via the raw command (mongo.c has update_one only); nModified = alerts this call closed */
    bson_init(&cmd);
    bson_append_cstr(&cmd, "update", COLL);
    bson_append_array_begin(&cmd, "updates");
    bson_append_doc_begin(&cmd, "0");
    bson_append_raw_doc(&cmd, "q", BSON_T_DOC, bson_data(&f), bson_len(&f));
    bson_append_raw_doc(&cmd, "u", BSON_T_DOC, bson_data(&u), bson_len(&u));
    bson_append_bool(&cmd, "multi", 1);
    bson_append_doc_end(&cmd);
    bson_append_array_end(&cmd);
    if (rc == 0) rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(req->db, &cmd, &rep);
    bson_iter it;
    if (rc == 0 && (bson_find(rep.p, rep.len, "nModified", &it) != 1 || bson_iter_as_int64(&it, &n) != 0)) rc = -EPROTO;
    bson_free(&cmd);
    bson_free(&f);
    bson_free(&u);
    buf_free(&rep);
    if (rc == -ETIMEDOUT) return timed_out(resp, 0);
    if (rc != 0) return db_error(req, resp, "close alerts", rc);
    char out[48];
    int len = snprintf(out, sizeof out, "{\"closed\":%lld}", (long long)n);
    if (len < 0 || (size_t)len >= sizeof out) return -EINVAL;
    return resp_json(resp, 200, out, (size_t)len);
}

/* ------------------------------------------------------------------ M10-R archive retention (D57) */
static int g_retention_days = 30;

int alerts_set_retention_days(int days) {
    if (days < ALERTS_RETENTION_MIN || days > ALERTS_RETENTION_MAX) return -EINVAL;
    __atomic_store_n(&g_retention_days, days, __ATOMIC_RELEASE);
    return 0;
}

int alerts_retention_days(void) { return __atomic_load_n(&g_retention_days, __ATOMIC_ACQUIRE); }

/* 1 when the index key doc is exactly {ALERTS_TTL_FIELD: <number>}. */
static int ttl_key(const uint8_t *k, size_t kl) {
    bson_iter it;
    int n = 0, hit = 0, r;
    if (bson_iter_init(&it, k, kl) != 0) return 0;
    while ((r = bson_iter_next(&it)) > 0) {
        n++;
        if (!strcmp(it.key, ALERTS_TTL_FIELD)) hit = 1;
    }
    return r == 0 && n == 1 && hit;
}

int alerts_ttl_scan(const uint8_t *reply, size_t len, alerts_ttl_state *st) {
    bson_iter it, a, e;
    const uint8_t *ad, *ed, *kd;
    size_t al, el, kl;
    int r;
    memset(st, 0, sizeof *st);
    if (bson_find(reply, len, "cursor.firstBatch", &it) != 1 || it.type != BSON_T_ARRAY || bson_iter_doc(&it, &ad, &al) != 0 ||
        bson_iter_init(&a, ad, al) != 0) return -EBADMSG;
    while ((r = bson_iter_next(&a)) > 0) {
        if (a.type != BSON_T_DOC || bson_iter_doc(&a, &ed, &el) != 0) return -EBADMSG;
        if (bson_find(ed, el, "key", &e) != 1 || e.type != BSON_T_DOC || bson_iter_doc(&e, &kd, &kl) != 0) return -EBADMSG;
        if (!ttl_key(kd, kl)) continue;
        str_t nm;
        int64_t ttl = 0;
        if (bson_find(ed, el, "name", &e) != 1 || bson_iter_utf8(&e, &nm) != 0 || nm.n == 0 || nm.n >= sizeof st->name)
            return -EBADMSG;
        int has = bson_find(ed, el, "expireAfterSeconds", &e) == 1;
        if (has && bson_iter_as_int64(&e, &ttl) != 0) return -EBADMSG;
        if (st->found && (st->has_ttl || !has)) continue;   /* two on the field (asc + desc): prefer the TTL one */
        st->found = 1;
        st->has_ttl = has;
        st->ttl = ttl;
        memcpy(st->name, nm.p, nm.n);
        st->name[nm.n] = '\0';
    }
    return r == 0 ? 0 : -EBADMSG;
}

int alerts_ttl_action(const alerts_ttl_state *st, int days) {
    if (!st->found) return ALERTS_TTL_CREATE;
    if (!st->has_ttl) return ALERTS_TTL_CONVERT;
    return st->ttl == (int64_t)days * 86400 ? ALERTS_TTL_OK : ALERTS_TTL_UPDATE;
}

int alerts_ttl_create_cmd(bson_t *cmd, int days) {
    bson_init(cmd);
    if (days < ALERTS_RETENTION_MIN || days > ALERTS_RETENTION_MAX) { (void)bson_finish(cmd); return -EINVAL; }
    bson_append_cstr(cmd, "createIndexes", COLL);
    bson_append_array_begin(cmd, "indexes");
    bson_append_doc_begin(cmd, "0");
    bson_append_doc_begin(cmd, "key"); bson_append_int32(cmd, ALERTS_TTL_FIELD, -1); bson_append_doc_end(cmd);
    bson_append_cstr(cmd, "name", ALERTS_TTL_NAME);
    bson_append_int32(cmd, "expireAfterSeconds", days * 86400);   /* <= 315360000, fits int32 */
    bson_append_doc_end(cmd);
    bson_append_array_end(cmd);
    return bson_finish(cmd);
}

int alerts_ttl_drop_cmd(bson_t *cmd, const char *name) {
    bson_init(cmd);
    if (!name || !*name) { (void)bson_finish(cmd); return -EINVAL; }
    bson_append_cstr(cmd, "dropIndexes", COLL);
    bson_append_cstr(cmd, "index", name);
    return bson_finish(cmd);
}

/* One command; 0 or negative errno, logging "<what> failed" on error. IndexNotFound (27) counts as done for a drop. */
static int ttl_run(mongo_conn *c, bson_t *cmd, int rc, int days, const char *what, int drop) {
    buf_t rep = { 0 };
    if (rc == 0) rc = mongo_command(c, cmd, &rep);
    bson_free(cmd);
    buf_free(&rep);
    if (rc == -EIO && drop && mongo_last_code(c) == 27) rc = 0;
    if (rc != 0) siem_log("alerts archive TTL: %d days: %s failed: %s (%s)", days, what, strerror(-rc), mongo_last_error(c));
    return rc;
}

/* No collMod (the app role lacks it, by design): CONVERT and UPDATE drop the old index, then create the TTL one.
 * If the create fails after the drop, the error is returned and the next ensure sees no index and creates it. */
int alerts_ttl_ensure(mongo_conn *c, int days) {
    static const char *const WHAT[] = { "ok", "created", "converted", "updated" };
    alerts_ttl_state st;
    bson_t cmd;
    buf_t rep = { 0 };
    bson_init(&cmd);
    bson_append_cstr(&cmd, "listIndexes", COLL);
    int rc = bson_finish(&cmd);
    if (rc == 0) rc = mongo_command(c, &cmd, &rep);
    bson_free(&cmd);
    if (rc == -EIO && mongo_last_code(c) == 26) { memset(&st, 0, sizeof st); rc = 0; }   /* NamespaceNotFound: no alerts yet */
    else if (rc == 0) rc = alerts_ttl_scan(rep.p, rep.len, &st);
    buf_free(&rep);
    if (rc != 0) { siem_log("alerts archive TTL: list indexes: %s (%s)", strerror(-rc), mongo_last_error(c)); return rc; }
    int act = alerts_ttl_action(&st, days);
    if (act == ALERTS_TTL_CONVERT || act == ALERTS_TTL_UPDATE) {
        rc = ttl_run(c, &cmd, alerts_ttl_drop_cmd(&cmd, st.name), days, "drop old index", 1);
        if (rc != 0) return rc;
    }
    if (act != ALERTS_TTL_OK) {
        rc = ttl_run(c, &cmd, alerts_ttl_create_cmd(&cmd, days), days, "create", 0);
        if (rc != 0) return rc;
    }
    siem_log("alerts archive TTL: %d days (%s)", days, WHAT[act]);
    return 0;
}

int alerts_archive_policy(const http_req *req, http_resp *resp) {
    (void)req;
    char b[40];
    int n = snprintf(b, sizeof b, "{\"retention_days\":%d}", alerts_retention_days());
    if (n < 0 || (size_t)n >= sizeof b) return resp_error(resp, 500, "internal", "internal error");
    return resp_json(resp, 200, b, (size_t)n);
}
