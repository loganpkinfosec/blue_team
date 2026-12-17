/* mongo.h — minimal MongoDB client: OP_MSG over TCP + SCRAM-SHA-256. OWNER: crew-2.
 *
 * THREADING: a mongo_conn is NOT thread-safe by design (no locks, shared scratch buffers).
 * Use exactly one connection per worker thread. Buffers returned to callbacks point into the
 * connection's receive buffer and are valid only until the callback returns.
 *
 * ERRORS: 0 on success, negative errno on failure. I/O or protocol failures close the socket
 * and return -EPIPE / -ECONNRESET / -ETIMEDOUT / -EPROTO; every later call then returns -EPIPE
 * until mongo_reconnect(c) succeeds. Server-side command errors (ok:0, writeErrors) do NOT
 * poison the connection: -EEXIST (11000 dup key), -EACCES (auth, code 18), -EPERM (13),
 * -EIO otherwise; details via mongo_last_error()/mongo_last_code().
 * Documents passed in as bson_t must have been bson_finish()ed. */
#ifndef SIEM_MONGO_H
#define SIEM_MONGO_H

#include "common.h"
#include "bson.h"

typedef struct mongo_cfg {
    const char *host; int port;
    const char *user, *pass, *authdb, *db;   /* user NULL/"" => no auth; authdb default "admin" */
    int timeout_ms;                          /* connect + per-message I/O deadline; <=0 => 5000 */
} mongo_cfg;

typedef struct mongo_conn mongo_conn;
typedef int (*mongo_doc_cb)(const uint8_t *doc, size_t len, void *ud); /* nonzero => stop early */

int  mongo_connect(const mongo_cfg *cfg, mongo_conn **out);   /* TCP + hello + SCRAM-SHA-256 */
void mongo_close(mongo_conn *c);                              /* NULL ok; wipes the stored password */
int  mongo_reconnect(mongo_conn *c);                          /* reuse stored cfg; 0 or error */
int  mongo_is_open(const mongo_conn *c);

int  mongo_insert_one(mongo_conn *c, const char *coll, const bson_t *doc);   /* -EEXIST on dup key */
/* One OP_MSG insert, ordered:false (split at 100000 docs / max message size). Returns the first doc/command
 * error (e.g. -EEXIST) after still attempting every doc; the connection stays open on server-side errors. */
int  mongo_insert_many(mongo_conn *c, const char *coll, const bson_t *const *docs, int n);
/* limit<=0: no limit. Follows getMore; killCursors if cb stops early. sort/filter nullable. */
int  mongo_find(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *sort,
                int64_t limit, mongo_doc_cb cb, void *ud);
/* As mongo_find plus projection (nullable) and maxTimeMS (0 = none; server aborts with -EIO/code 50). */
int  mongo_find_ex(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *sort,
                   const bson_t *projection, int64_t limit, int max_time_ms, mongo_doc_cb cb, void *ud);
int  mongo_delete_one(mongo_conn *c, const char *coll, const bson_t *filter); /* 0 deleted, -ENOENT none */
/* update must be an operator doc, e.g. {$inc:{hit_count:1}}. 0 matched, -ENOENT none. */
int  mongo_update_one(mongo_conn *c, const char *coll, const bson_t *filter, const bson_t *update);
/* keys e.g. {token:1}; name NUL-terminated. Idempotent. */
int  mongo_create_index(mongo_conn *c, const char *coll, const bson_t *keys, const char *name, int unique);
/* Raw command: "$db" appended automatically if absent. reply = full reply doc (valid even when
 * the server answered ok:0, in which case the mapped error is returned). */
int  mongo_command(mongo_conn *c, const bson_t *cmd, buf_t *reply);

const char *mongo_last_error(const mongo_conn *c);   /* server errmsg of last failed call, or "" */
int  mongo_last_code(const mongo_conn *c);           /* server error code, 0 if none */

#endif
