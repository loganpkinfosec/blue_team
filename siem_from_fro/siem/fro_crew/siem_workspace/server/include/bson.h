/* bson.h — minimal BSON builder/reader. OWNER: crew-2. Not thread-safe per object.
 * Builder: sticky error; after any failure bson_finish() returns it. Reader: fully
 * bounds-checked, treats input as hostile (nesting <= BSON_MAX_DEPTH). */
#ifndef SIEM_BSON_H
#define SIEM_BSON_H

#include "common.h"

#define BSON_MAX_DEPTH 64
#define BSON_MAX_DOC   (48u * 1024 * 1024) /* Mongo's hard limit is 16 MiB; headroom for commands */

enum {
    BSON_T_DOUBLE = 0x01, BSON_T_UTF8 = 0x02, BSON_T_DOC = 0x03, BSON_T_ARRAY = 0x04,
    BSON_T_BINARY = 0x05, BSON_T_OID = 0x07, BSON_T_BOOL = 0x08, BSON_T_DATETIME = 0x09,
    BSON_T_NULL = 0x0A, BSON_T_REGEX = 0x0B, BSON_T_INT32 = 0x10, BSON_T_TIMESTAMP = 0x11,
    BSON_T_INT64 = 0x12, BSON_T_DECIMAL128 = 0x13, BSON_T_MINKEY = 0xFF, BSON_T_MAXKEY = 0x7F
};

/* ---- builder ---- */
typedef struct { buf_t b; size_t stack[16]; int depth; int err; } bson_t;

void bson_init(bson_t *d);          /* starts empty doc (reserves length header) */
int  bson_finish(bson_t *d);        /* closes root; 0 or sticky error. Idempotent. */
void bson_free(bson_t *d);
static inline const uint8_t *bson_data(const bson_t *d) { return d->b.p; }
static inline size_t bson_len(const bson_t *d) { return d->b.len; }

/* key must not contain NUL (else sticky -EINVAL). */
void bson_append_utf8(bson_t *d, const char *key, const char *v, size_t n);
void bson_append_cstr(bson_t *d, const char *key, const char *v);
void bson_append_int32(bson_t *d, const char *key, int32_t v);
void bson_append_int64(bson_t *d, const char *key, int64_t v);
void bson_append_double(bson_t *d, const char *key, double v);
void bson_append_bool(bson_t *d, const char *key, int v);
void bson_append_null(bson_t *d, const char *key);
void bson_append_datetime(bson_t *d, const char *key, int64_t ms_since_epoch);
void bson_append_binary(bson_t *d, const char *key, uint8_t subtype, const void *p, size_t n);
void bson_append_oid(bson_t *d, const char *key, const uint8_t oid[12]);
void bson_append_doc_begin(bson_t *d, const char *key);   /* nesting <= 15 levels via builder */
void bson_append_doc_end(bson_t *d);
void bson_append_array_begin(bson_t *d, const char *key);
void bson_append_array_end(bson_t *d);
/* append an already-valid raw document/array (validated here) */
void bson_append_raw_doc(bson_t *d, const char *key, int type, const uint8_t *doc, size_t len);

/* ObjectId: 4B BE time + 5B per-process random + 3B atomic counter. Thread-safe. */
int  bson_oid_generate(uint8_t oid[12]);
void bson_oid_to_hex(const uint8_t oid[12], char out[25]);
int  bson_oid_from_hex(const char *hex, size_t n, uint8_t oid[12]); /* 0 / -EINVAL */

/* ---- reader ---- */
typedef struct {
    const uint8_t *p, *end;      /* cursor / end of document (excl. final NUL) */
    int type; const char *key;   /* key is NUL-terminated inside the doc */
    const uint8_t *val; size_t val_len; /* raw value bytes */
} bson_iter;

int bson_validate(const uint8_t *doc, size_t len);              /* full recursive check; 0 / -EBADMSG */
int bson_iter_init(bson_iter *it, const uint8_t *doc, size_t len); /* 0 / -EBADMSG; len must equal header */
int bson_iter_next(bson_iter *it);   /* 1 = element, 0 = end, <0 = malformed */

/* typed getters: 0 or -EINVAL on type mismatch */
int bson_iter_int32(const bson_iter *it, int32_t *out);
int bson_iter_int64(const bson_iter *it, int64_t *out);    /* int64 only */
int bson_iter_double(const bson_iter *it, double *out);
int bson_iter_bool(const bson_iter *it, int *out);
int bson_iter_datetime(const bson_iter *it, int64_t *out);
int bson_iter_utf8(const bson_iter *it, str_t *out);       /* not copied; NUL-terminated in doc */
int bson_iter_oid(const bson_iter *it, const uint8_t **oid12);
int bson_iter_binary(const bson_iter *it, uint8_t *subtype, const uint8_t **p, size_t *n);
int bson_iter_doc(const bson_iter *it, const uint8_t **doc, size_t *len); /* doc or array */
int bson_iter_as_int64(const bson_iter *it, int64_t *out); /* int32/int64/double(integral) */
int bson_iter_as_double(const bson_iter *it, double *out);
/* dotted lookup ("a.b.c"); descends into docs/arrays (array index as key).
 * 1 found (it set), 0 not found, <0 malformed. */
int bson_find(const uint8_t *doc, size_t len, const char *dotted, bson_iter *it);

/* Extended JSON (relaxed-ish): ObjectId {"$oid"}, date {"$date":ms}, int64 as number,
 * binary {"$binary":{"base64":..,"subType":"xx"}}. Appends to out. */
int bson_to_json(buf_t *out, const uint8_t *doc, size_t len);

#endif
