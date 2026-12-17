/* nosql.c — whitelist validator + BSON builder for user Mongo filters. Anything not explicitly allowed is rejected.
 * Each container is built in its own bson_t and spliced into the parent (the builder nests only 15 levels). */
#include "nosql.h"
#include "json.h"
#include <stdio.h>
#include <stdarg.h>
#include <math.h>

#define MAX_DEPTH 32            /* nested JSON containers, top object = 1 */
#define MAX_INPUT (256 * 1024)
#define MAX_PATH 256
#define MAX_REGEX 1024
#define MAX_ARR 1000            /* $and/$or/$nor/$in element cap */

typedef struct { char *err; size_t errn; } ctx;

static int fail(ctx *x, const char *fmt, ...) {
    if (x->err && x->errn) { va_list ap; va_start(ap, fmt); vsnprintf(x->err, x->errn, fmt, ap); va_end(ap); }
    return -EINVAL;
}

enum { K_LOGIC, K_CMP, K_SET, K_EXISTS, K_REGEX, K_OPTIONS, K_NOT, K_ELEM, K_SIZE };
static const struct { const char *name; int kind; } OPS[] = {
    {"$and", K_LOGIC}, {"$or", K_LOGIC}, {"$nor", K_LOGIC},
    {"$eq", K_CMP}, {"$ne", K_CMP}, {"$gt", K_CMP}, {"$gte", K_CMP}, {"$lt", K_CMP}, {"$lte", K_CMP},
    {"$in", K_SET}, {"$nin", K_SET}, {"$all", K_SET},
    {"$exists", K_EXISTS}, {"$regex", K_REGEX}, {"$options", K_OPTIONS}, {"$not", K_NOT},
    {"$elemMatch", K_ELEM}, {"$size", K_SIZE},
};
static const char *const ROOTS[] = { "raw", "body", "category", "src_ip", "content_type", "size", "received_at", "webhook_id" };

static int op_kind(const char *k) {
    for (size_t i = 0; i < SIEM_ARRAY_LEN(OPS); i++) if (!strcmp(OPS[i].name, k)) return OPS[i].kind;
    return -1;
}

static int key_ok(ctx *x, const json_val *m) {
    if (m->klen == 0 || strlen(m->key) != m->klen) return fail(x, "invalid field name");
    return 0;
}

static int path_ok(ctx *x, const json_val *m, int rel) {
    int rc = key_ok(x, m);
    if (rc) return rc;
    const char *p = m->key;
    if (m->klen > MAX_PATH) return fail(x, "field path too long");
    if (strchr(p, '$')) return fail(x, "'$' not allowed in field name '%.48s'", p);
    if (p[0] == '.' || p[m->klen - 1] == '.' || strstr(p, "..")) return fail(x, "invalid field path '%.48s'", p);
    if (rel) return 0;
    for (size_t i = 0; i < SIEM_ARRAY_LEN(ROOTS); i++) {
        size_t n = strlen(ROOTS[i]);
        if (!strncmp(p, ROOTS[i], n) && (p[n] == 0 || p[n] == '.')) return 0;
    }
    return fail(x, "field '%.48s' not allowed", p);
}

static int num_int(double d, int64_t *o) {
    if (!(fabs(d) <= 9007199254740992.0) || d != floor(d)) return 0;
    *o = (int64_t)d;
    return 1;
}

static int value(ctx *x, const json_val *v, int depth, const char *key, bson_t *out);
static int query_obj(ctx *x, const json_val *o, int rel, int depth, bson_t *out);
static int op_expr(ctx *x, const json_val *o, int depth, bson_t *out);

/* Child container built in `sub`, then spliced into out under key. */
#define SPLICE(rc, out, key, type, BODY) do { \
    bson_t sub; bson_init(&sub); (rc) = (BODY); \
    if (!(rc)) (rc) = bson_finish(&sub); \
    if (!(rc)) bson_append_raw_doc((out), (key), (type), sub.b.p, sub.b.len); \
    bson_free(&sub); } while (0)

static int value_obj(ctx *x, const json_val *o, int depth, bson_t *out) {
    size_t n = json_obj_len(o);
    for (size_t i = 0; i < n; i++) {
        const json_val *m = json_obj_at(o, i);
        int rc = key_ok(x, m);
        if (rc) return rc;
        if (m->key[0] == '$') return fail(x, "operator %.48s not allowed", m->key);
        if (strchr(m->key, '$')) return fail(x, "'$' not allowed in field name '%.48s'", m->key);
        rc = value(x, m, depth, m->key, out);
        if (rc) return rc;
    }
    return 0;
}

static int value_arr(ctx *x, const json_val *a, int depth, bson_t *out) {
    size_t n = json_arr_len(a);
    if (n > MAX_ARR) return fail(x, "array too long");
    for (size_t i = 0; i < n; i++) {
        char k[24]; snprintf(k, sizeof k, "%zu", i);
        int rc = value(x, json_arr_at(a, i), depth, k, out);
        if (rc) return rc;
    }
    return 0;
}

/* Operand/literal value; depth = depth of v itself. {"$date":ms} / {"$oid":hex} sole-key wrappers are converted. */
static int value(ctx *x, const json_val *v, int depth, const char *key, bson_t *out) {
    int64_t i; int rc = 0;
    switch (json_typeof(v)) {
    case JSON_NULL: bson_append_null(out, key); return 0;
    case JSON_BOOL: bson_append_bool(out, key, v->b); return 0;
    case JSON_NUM:
        if (num_int(v->u.num, &i)) bson_append_int64(out, key, i); else bson_append_double(out, key, v->u.num);
        return 0;
    case JSON_STR: bson_append_utf8(out, key, v->u.str, v->len); return 0;
    case JSON_ARR:
        if (depth > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
        SPLICE(rc, out, key, BSON_T_ARRAY, value_arr(x, v, depth + 1, &sub));
        return rc;
    default: break;
    }
    if (depth > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
    const json_val *m = json_obj_at(v, 0);
    if (json_obj_len(v) == 1 && (str_eq((str_t){ m->key, m->klen }, "$date") || str_eq((str_t){ m->key, m->klen }, "$oid"))) {
        if (m->key[1] == 'd') {
            if (json_typeof(m) != JSON_NUM || !num_int(m->u.num, &i)) return fail(x, "$date must be an integer number of ms");
            bson_append_datetime(out, key, i);
        } else {
            uint8_t oid[12];
            if (json_typeof(m) != JSON_STR || bson_oid_from_hex(m->u.str, m->len, oid)) return fail(x, "$oid must be 24 hex digits");
            bson_append_oid(out, key, oid);
        }
        return 0;
    }
    SPLICE(rc, out, key, BSON_T_DOC, value_obj(x, v, depth + 1, &sub));
    return rc;
}

static int has_dollar_key(const json_val *o) {
    for (size_t i = 0; i < json_obj_len(o); i++) if (json_obj_at(o, i)->klen && json_obj_at(o, i)->key[0] == '$') return 1;
    return 0;
}

/* One "$op": operand member at field level (or relative level inside $elemMatch). depth = depth of the object holding m. */
static int field_op(ctx *x, const json_val *m, int depth, bson_t *out) {
    int rc = key_ok(x, m), k = op_kind(m->key);
    if (rc) return rc;
    if (k < 0) return fail(x, "operator %.48s not allowed", m->key);
    int64_t i; int b;
    switch (k) {
    case K_CMP: return value(x, m, depth + 1, m->key, out);
    case K_SET:
        if (json_typeof(m) != JSON_ARR) return fail(x, "%s needs an array", m->key);
        return value(x, m, depth + 1, m->key, out);
    case K_EXISTS:
        if (json_get_bool(m, &b)) return fail(x, "$exists needs true or false");
        bson_append_bool(out, m->key, b); return 0;
    case K_REGEX: case K_OPTIONS:
        if (json_typeof(m) != JSON_STR || m->len > MAX_REGEX || strlen(m->u.str) != m->len)
            return fail(x, "%s needs a string of at most %d bytes", m->key, MAX_REGEX);
        if (k == K_OPTIONS && (m->len > 4 || strspn(m->u.str, "imsx") != m->len)) return fail(x, "$options may only contain i m s x");
        bson_append_utf8(out, m->key, m->u.str, m->len); return 0;
    case K_NOT:
        if (json_typeof(m) != JSON_OBJ) return fail(x, "$not needs an operator object");
        if (depth + 1 > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
        SPLICE(rc, out, m->key, BSON_T_DOC, op_expr(x, m, depth + 1, &sub));
        return rc;
    case K_ELEM:
        if (json_typeof(m) != JSON_OBJ || json_obj_len(m) == 0) return fail(x, "$elemMatch needs a non-empty object");
        if (depth + 1 > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
        SPLICE(rc, out, m->key, BSON_T_DOC, query_obj(x, m, 1, depth + 1, &sub));
        return rc;
    case K_SIZE:
        if (json_typeof(m) != JSON_NUM || !num_int(m->u.num, &i) || i < 0 || i > INT32_MAX) return fail(x, "$size needs a non-negative integer");
        bson_append_int32(out, m->key, (int32_t)i); return 0;
    default: return fail(x, "operator %.48s not valid here", m->key);
    }
}

static int op_expr(ctx *x, const json_val *o, int depth, bson_t *out) {
    size_t n = json_obj_len(o);
    int regex = 0, opts = 0;
    if (n == 0) return fail(x, "empty operator object");
    for (size_t i = 0; i < n; i++) {
        const json_val *m = json_obj_at(o, i);
        if (m->klen == 0 || m->key[0] != '$') return fail(x, "cannot mix operators and field names");
        int k = op_kind(m->key);
        if (k == K_LOGIC) return fail(x, "operator %.48s not valid here", m->key);
        regex |= k == K_REGEX; opts |= k == K_OPTIONS;
        int rc = field_op(x, m, depth, out);
        if (rc) return rc;
    }
    if (opts && !regex) return fail(x, "$options needs $regex");
    return 0;
}

static int logic_arr(ctx *x, const json_val *a, int rel, int depth, bson_t *out) {
    size_t n = json_arr_len(a);
    if (n == 0 || n > MAX_ARR) return fail(x, "logical operator needs 1..%d objects", MAX_ARR);
    for (size_t i = 0; i < n; i++) {
        const json_val *e = json_arr_at(a, i);
        char k[24]; snprintf(k, sizeof k, "%zu", i);
        if (json_typeof(e) != JSON_OBJ) return fail(x, "logical operator needs an array of objects");
        if (depth > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
        int rc;
        SPLICE(rc, out, k, BSON_T_DOC, query_obj(x, e, rel, depth, &sub));
        if (rc) return rc;
    }
    return 0;
}

/* depth = depth of o. rel=1: inside $elemMatch (paths relative to the element, bare operators allowed). */
static int query_obj(ctx *x, const json_val *o, int rel, int depth, bson_t *out) {
    if (depth > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
    for (size_t i = 0; i < json_obj_len(o); i++) {
        const json_val *m = json_obj_at(o, i);
        int rc = key_ok(x, m);
        if (rc) return rc;
        if (m->key[0] == '$') {
            if (op_kind(m->key) == K_LOGIC) {
                if (json_typeof(m) != JSON_ARR) return fail(x, "%s needs an array", m->key);
                if (depth + 1 > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
                SPLICE(rc, out, m->key, BSON_T_ARRAY, logic_arr(x, m, rel, depth + 2, &sub));
            } else if (rel && op_kind(m->key) >= 0) rc = field_op(x, m, depth, out);
            else rc = fail(x, op_kind(m->key) >= 0 ? "operator %.48s not valid here" : "operator %.48s not allowed", m->key);
        } else if ((rc = path_ok(x, m, rel)) != 0) {
        } else if (json_typeof(m) == JSON_OBJ && has_dollar_key(m) &&
                   !(json_obj_len(m) == 1 && (!strcmp(json_obj_at(m, 0)->key, "$date") || !strcmp(json_obj_at(m, 0)->key, "$oid")))) {
            if (depth + 1 > MAX_DEPTH) return fail(x, "nesting deeper than %d", MAX_DEPTH);
            SPLICE(rc, out, m->key, BSON_T_DOC, op_expr(x, m, depth + 1, &sub));
        } else rc = value(x, m, depth + 1, m->key, out);
        if (rc) return rc;
    }
    return 0;
}

int nosql_filter_build(const char *json, size_t n, bson_t *out, char *err, size_t errn) {
    ctx x = { err, errn };
    if (err && errn) err[0] = 0;
    if (!json || !out) return fail(&x, "bad arguments");
    memset(out, 0, sizeof *out);
    if (n > MAX_INPUT) return fail(&x, "filter too large");
    json_doc *d = NULL;
    int rc = json_parse(json, n, &d);
    if (rc == -E2BIG) return fail(&x, "nesting deeper than %d", MAX_DEPTH);
    if (rc == -ENOMEM) return rc;
    if (rc) return fail(&x, "invalid JSON");
    const json_val *root = json_root(d);
    bson_init(out);
    if (json_typeof(root) != JSON_OBJ) rc = fail(&x, "filter must be a JSON object");
    else rc = query_obj(&x, root, 0, 1, out);
    if (!rc) rc = bson_finish(out);
    json_free(d);
    if (rc) { bson_free(out); memset(out, 0, sizeof *out); if (rc != -EINVAL && rc != -ENOMEM) rc = -EINVAL; }
    return rc;
}
