/* jsonbson.c — JSON tree → BSON. OWNER: crew-2.
 * Recursion is bounded by the parser's JSON_MAX_DEPTH (64); we additionally refuse deeper
 * trees (-EINVAL) in case a tree was built some other way. The bson builder only nests 15
 * levels, so below that we build a child in a fresh bson_t and splice it with raw_doc. */
#include "jsonbson.h"

#define BUILDER_NEST_LIMIT 15

static int rec(bson_t *out, const char *key, const json_val *v, size_t *skipped, int depth);

static inline int key_ok(const json_val *m) {
    if (!m->key || m->klen == 0 || m->key[0] == '$') return 0;
    return memchr(m->key, '.', m->klen) == NULL && memchr(m->key, 0, m->klen) == NULL;
}

static inline void idx_key(size_t i, char out[24]) {
    char t[24]; size_t n = 0;
    do { t[n++] = (char)('0' + i % 10); i /= 10; } while (i && n < sizeof t);
    for (size_t k = 0; k < n; k++) out[k] = t[n - 1 - k];
    out[n] = 0;
}

/* Fill an already-open container (builder positioned inside it). */
static int fill(bson_t *b, const json_val *v, size_t *skipped, int depth) {
    int rc;
    if (v->type == JSON_ARR) {
        char k[24];
        for (size_t i = 0; i < v->len; i++) {
            idx_key(i, k);
            if ((rc = rec(b, k, &v->u.items[i], skipped, depth)) < 0) return rc;
        }
    } else {
        for (size_t i = 0; i < v->len; i++) {
            const json_val *m = &v->u.items[i];
            if (!key_ok(m)) { (*skipped)++; continue; }
            if ((rc = rec(b, m->key, m, skipped, depth)) < 0) return rc;
        }
    }
    return 0;
}

static int rec(bson_t *out, const char *key, const json_val *v, size_t *skipped, int depth) {
    if (!out || !key || !v || !skipped) return -EINVAL;
    if (depth > JSON_MAX_DEPTH) return -EINVAL;
    switch (json_typeof(v)) {
    case JSON_NULL: bson_append_null(out, key); break;
    case JSON_BOOL: bson_append_bool(out, key, v->b != 0); break;
    case JSON_STR:  bson_append_utf8(out, key, v->u.str, v->len); break;
    case JSON_NUM: {
        double x = v->u.num;
        if (x >= -9007199254740992.0 && x <= 9007199254740992.0 && x == (double)(int64_t)x)
            bson_append_int64(out, key, (int64_t)x);
        else
            bson_append_double(out, key, x);
        break;
    }
    case JSON_ARR:
    case JSON_OBJ: {
        int is_arr = v->type == JSON_ARR, rc;
        if (out->depth >= 0 && out->depth < BUILDER_NEST_LIMIT) {
            if (is_arr) bson_append_array_begin(out, key); else bson_append_doc_begin(out, key);
            rc = fill(out, v, skipped, depth + 1);
            if (rc < 0) return rc;
            if (is_arr) bson_append_array_end(out); else bson_append_doc_end(out);
        } else {
            bson_t sub;
            bson_init(&sub);
            rc = fill(&sub, v, skipped, depth + 1);
            if (rc == 0) rc = bson_finish(&sub);
            if (rc == 0)
                bson_append_raw_doc(out, key, is_arr ? BSON_T_ARRAY : BSON_T_DOC,
                                    bson_data(&sub), bson_len(&sub));
            bson_free(&sub);
            if (rc < 0) return rc;
        }
        break;
    }
    default: return -EINVAL;
    }
    return out->err ? (out->err < 0 ? out->err : -EINVAL) : 0;
}

int json_to_bson_append(bson_t *out, const char *key, const json_val *v, size_t *skipped_keys) {
    return rec(out, key, v, skipped_keys, 1);
}
