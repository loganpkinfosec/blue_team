/* json.h — strict RFC 8259 parser (arena tree, depth limit 64) + string writer. OWNER: crew-3. */
#ifndef SIEM_JSON_H
#define SIEM_JSON_H

#include "common.h"

#define JSON_MAX_DEPTH 64

typedef enum { JSON_NULL, JSON_BOOL, JSON_NUM, JSON_STR, JSON_ARR, JSON_OBJ } json_type;

/* One node. For object members, key/klen name the member (NUL-terminated copy in the arena).
 * Treat as read-only; use the accessors. */
typedef struct json_val json_val;
struct json_val {
    uint8_t type;       /* json_type */
    uint8_t b;          /* JSON_BOOL value */
    uint32_t klen;      /* member key length (object members only) */
    const char *key;
    size_t len;         /* STR: byte length; ARR/OBJ: element count */
    union { double num; const char *str; json_val *items; } u;
};
typedef struct json_doc json_doc;

/* Parse exactly one JSON value spanning all of s[0..n) (whitespace allowed around it).
 * 0 on success. -EINVAL syntax/UTF-8/duplicate key/trailing garbage, -E2BIG nesting > 64,
 * -ERANGE number not representable as finite double, -ENOMEM. Never reads past s+n. */
int  json_parse(const char *s, size_t n, json_doc **out);
void json_free(json_doc *d);                 /* NULL-safe */
const json_val *json_root(const json_doc *d);

static inline json_type json_typeof(const json_val *v) { return (json_type)v->type; }

/* Object lookup (linear scan; keys are unique after parse). NULL if absent / not an object. */
const json_val *json_obj_get(const json_val *obj, const char *key);

/* Typed getters: 0 on success, -EINVAL on NULL or type mismatch. Strings are decoded UTF-8,
 * NUL-terminated (out->p[out->n] == 0), may contain embedded NULs from \u0000. */
static inline int json_get_str(const json_val *v, str_t *out) {
    if (!v || v->type != JSON_STR) return -EINVAL;
    out->p = v->u.str; out->n = v->len; return 0;
}
static inline int json_get_bool(const json_val *v, int *out) {
    if (!v || v->type != JSON_BOOL) return -EINVAL;
    *out = v->b; return 0;
}
static inline int json_get_num(const json_val *v, double *out) {
    if (!v || v->type != JSON_NUM) return -EINVAL;
    *out = v->u.num; return 0;
}
static inline size_t json_arr_len(const json_val *a) { return (a && a->type == JSON_ARR) ? a->len : 0; }
static inline const json_val *json_arr_at(const json_val *a, size_t i) {
    return (a && a->type == JSON_ARR && i < a->len) ? &a->u.items[i] : NULL;
}
/* Object iteration helpers (insertion order). */
static inline size_t json_obj_len(const json_val *o) { return (o && o->type == JSON_OBJ) ? o->len : 0; }
static inline const json_val *json_obj_at(const json_val *o, size_t i) {
    return (o && o->type == JSON_OBJ && i < o->len) ? &o->u.items[i] : NULL;
}

/* Append s[0..n) as a quoted, escaped JSON string. Output is always valid JSON and valid UTF-8:
 * invalid input bytes become U+FFFD. 0 or -ENOMEM. */
int json_write_str(buf_t *b, const char *s, size_t n);

#endif
