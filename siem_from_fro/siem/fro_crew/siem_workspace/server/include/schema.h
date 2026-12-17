/* schema.h — declarative log-schema registry (PLAN.md M15 D68). CONTRACT written by Fro; OWNER of schema.c: crew-1.
 * Consumers: proctree.c and api.c/query.c (crew-2), main.c (crew-1).
 * Changing this header means asking Fro first: crew-2 builds against it in parallel.
 *
 * Schema files are JSON in schema_dir (default web/schemas), listed in index.json in priority order. Each file is
 * validated on its own: a bad file is skipped and logged, and the others load. A registry is an immutable snapshot.
 * A reload builds a new snapshot and swaps it in. Readers hold a reference (acquire/release), so a reload never
 * frees a schema in use. Thread-safe: any worker may call any function.
 *
 * Paths are dot-separated, relative to the event's `body` document. A numeric segment indexes an array.
 * Conditions (<cond>) are evaluated on the body's raw BSON with bson_find() semantics:
 *   all / any / not / {path, exists} / {path, eq} / {path, in} / {path, type}.
 * eq/in compare a string to a string, a number to a number (int32/int64/double compare by value), a bool to a bool,
 * and null to null. No regex on the server.
 */
#ifndef SIEM_SCHEMA_H
#define SIEM_SCHEMA_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct schema schema_t;          /* opaque; owned by the registry snapshot */

/* Load every schema in @dir (index.json + listed files). 0 = loaded (even with zero valid schemas: logged);
 * -1 = dir or index.json unreadable or unparseable (err filled; siemd fails closed at start, as other config does). */
int  schema_registry_init(const char *dir, char *err, size_t errlen);
/* Re-read when any listed file's (or index.json's) mtime/size changed. Checks at most once per second; cheap when
 * nothing changed. A failed reload keeps the previous snapshot (logged). */
void schema_registry_maybe_reload(void);
void schema_registry_shutdown(void);
/* --check: validate @dir without installing it. Writes one line per problem to @report (may be NULL).
 * Returns the number of bad files (0 = all good), or -1 if the dir/index is unreadable. */
int  schema_registry_check(const char *dir, char *report, size_t replen);

/* The first ENABLED schema whose detect cond matches @body (raw BSON of the event's body), with a reference taken;
 * NULL = unknown. The caller must schema_release() a non-NULL result. */
const schema_t *schema_acquire_detect(const uint8_t *body, size_t len);
/* By id (for a schema id already known), with a reference taken; NULL = none (or disabled). */
const schema_t *schema_acquire_id(const char *id);
void schema_release(const schema_t *s);

const char *schema_id(const schema_t *s);        /* "linux-kp" */
int         schema_version(const schema_t *s);   /* the schema's own "version" */
const char *schema_os(const schema_t *s);        /* "linux" | "windows" | "android" | "ios" | ... */
bool        schema_has_process(const schema_t *s);
/* "chain" (each exec carries its ancestry) or "parent_link" (each event carries its own and its parent's key). */
typedef enum { SCHEMA_MODEL_NONE = 0, SCHEMA_MODEL_CHAIN, SCHEMA_MODEL_PARENT_LINK } schema_model;
schema_model schema_process_model(const schema_t *s);

/* Conditions. ACTIVITY conds are SCHEMA_COND_ACTIVITY0 + i for i < schema_activity_count(). */
enum {
    SCHEMA_COND_DETECT = 0,
    SCHEMA_COND_EXEC,          /* process.exec_match: a process-creation line (any part) */
    SCHEMA_COND_COMPLETE,      /* process.parts.complete: the line that completes a multi-line exec */
    SCHEMA_COND_ACTIVITY0      /* activity[i].match */
};
/* Evaluates cond @which on @body. A @which out of range, or a cond the schema doesn't have, is false. */
bool schema_cond_eval(const schema_t *s, int which, const uint8_t *body, size_t len);

/* Paths (NULL = not set in this schema). */
enum {
    SCHEMA_P_EVENT_TYPE = 0,   /* "event" */
    SCHEMA_P_HOST,             /* "host" (top-level schema key; Q-M15-2) */
    SCHEMA_P_PART_GROUP,       /* process.parts.group  e.g. "seq" */
    SCHEMA_P_PART_INDEX,       /* process.parts.index  e.g. "part" */
    SCHEMA_P_CHAIN,            /* process.chain.path   e.g. "tree"   (model chain) */
    SCHEMA_P_CHAIN_DEPTH,      /* process.chain.depth  e.g. "depth" (relative to a chain element) */
    SCHEMA_P_NODE_KEY,         /* process.node.key     e.g. "uuid"  (relative to a chain element) */
    SCHEMA_P_SELF_KEY,         /* the line's own process key, top level, e.g. "uuid" (exec parts and activity) */
    SCHEMA_P_PARENT_KEY,       /* process.parent_link.parent_key   (model parent_link) */
    SCHEMA_P_TIME,             /* process.exec.time    e.g. "ts_ns" */
    SCHEMA_P__COUNT
};
const char *schema_path(const schema_t *s, int which);

size_t      schema_activity_count(const schema_t *s);
const char *schema_activity_kind(const schema_t *s, size_t i);   /* "mmap" | "network" | "file" | ... */
const char *schema_activity_key(const schema_t *s, size_t i);    /* path of the process key on that line */

/* Union of index_paths over the enabled schemas, deduplicated, in a stable order. It is a copy: the caller frees
 * it with schema_index_paths_free(). Returns the count (0 = none). Paths are body-relative; the caller prefixes "body.". */
size_t schema_index_paths(char ***out);
void   schema_index_paths_free(char **v, size_t n);

#endif /* SIEM_SCHEMA_H */
