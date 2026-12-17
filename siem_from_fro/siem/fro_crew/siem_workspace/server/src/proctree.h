/* proctree.h — GET /api/proctree (PLAN.md M15 D69, amended by Q-M15-2). OWNER: crew-2.
 * The backend is a fetcher: it loads the focus event, detects its schema (schema.h), and returns every stored line
 * the browser needs to assemble the tree (focus exec parts, descendants, siblings, their parts, per-node activity).
 * Every field path comes from the schema, never from the request; every query is built with the BSON builder,
 * scoped to the focus event's webhook_id (+ its host string when present, guarded so an array host never matches) and to category "endpoint" (the partial
 * filter of the body_*_ep indexes). */
#ifndef SIEM_PROCTREE_H
#define SIEM_PROCTREE_H
#include "bson.h"
#include "http.h"
#include "mongo.h"

#define PT_PATH_MAX   256     /* "body." + schema path */
#define PT_KEY_MAX    1024    /* a process key (kp.c uuid: 256 hex) */
#define PT_IN_CHUNK   500     /* $in batch size */
#define PT_OUT_MAX    ((size_t)4 << 20)   /* response cap */

/* Limits (config proctree_events_max / _sib_max / _act_max / _window_s). Defaults 2000 / 50 / 200 / 600.
 * Ranges: events 1..20000, sib 0..1000, act 0..10000 (0 disables), window 1..86400 s. 0 ok, -EINVAL (nothing changed).
 * Call once at start, before workers start. */
int  proctree_set_limits(int events_max, int sib_max, int act_max, int window_s);
/* Collection the handler reads (default "events"; tests use their own). Call before workers start. */
void proctree_set_collection(const char *coll);
/* Tests only: per-request store cap (bytes of event docs + part candidates; 0 = default 16 MiB) and response cap
 * (< 512 = default PT_OUT_MAX). Call before workers start. act_max applies per (node, activity kind). */
void proctree_set_test_caps(size_t store_max, size_t out_max);

/* GET /api/proctree?event=<24hex> (ROUTE_AUTH). Uses one dbpool connection for the whole request. */
int  proctree_api(const http_req *req, http_resp *resp);

/* Indexes on @coll: body.<p>:1 named body_<p, '.'→'_'>_ep for every schema_index_paths() entry, plus the compound
 * {webhook_id:1, body.seq:1, received_at:1} (webhook_body_seq_received_ep), all partial on {category:"endpoint"}.
 * createIndex only. Returns the first error (all are attempted; logged). */
int  proctree_ensure_indexes(mongo_conn *c, const char *coll);

/* ---- query builders, exposed for tests ---- */
/* A scalar BSON value (utf8, int32, int64, double, bool, null): raw value bytes, not copied. */
typedef struct { int type; const uint8_t *val; size_t len; } pt_val;
int pt_val_from_iter(const bson_iter *it, pt_val *out);           /* 0 / -EINVAL (not a scalar) */
int pt_val_eq(const pt_val *a, const pt_val *b);                  /* same type and bytes */

typedef struct {
    uint8_t webhook[12];
    int     has_host;
    char    host_path[PT_PATH_MAX];   /* "body.<host>" */
    pt_val  host;
} pt_scope;

/* "body." + schema path into out (PT_PATH_MAX). Refuses empty segments, '$'-prefixed segments, NUL. 0 / -EINVAL. */
int pt_body_path(char *out, const char *p1, const char *p2 /* nullable: appended as ".p2" */);
/* Host guard (scoped filters): <host_path>: {$eq: host, $type: "string", $not: {$type: "array"}}.
 * {webhook_id, category:"endpoint", [host guard], <group_path>: {$in: groups}, received_at: {$gte, $lte}} */
int pt_build_parts(bson_t *f, const pt_scope *sc, const char *group_path, const pt_val *groups, size_t n,
                   int64_t from_ms, int64_t to_ms);
/* {webhook_id, category:"endpoint", [host guard], <path>: {$in: keys}} — descendants, activity (and siblings without a depth path). */
int pt_build_keys(bson_t *f, const pt_scope *sc, const char *path, const char *const *keys, size_t n);
/* Real siblings: scope + {<chain_path>: {$elemMatch: {<node>: parent, <depth>: {$in: [0, 1]}}}} (body.tree.uuid index). */
int pt_build_siblings(bson_t *f, const pt_scope *sc, const char *chain_path, const char *node, const char *depth,
                      const char *parent);
/* {_id:1, received_at:1, webhook_id:1, category:1, body:1} */
int pt_build_projection(bson_t *p);

#endif
