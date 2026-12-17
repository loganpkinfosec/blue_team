/* nosql.h — validate a user-supplied Mongo filter (JSON) and build it as BSON. CONTRACT OWNER: Fro.
 * IMPLEMENTER: crew-2 (server/src/nosql.c). Security-critical: this is the only path user JSON takes into a query.
 * Allowed operators: $and $or $nor $not $eq $ne $gt $gte $lt $lte $in $nin $exists $regex $options $all $elemMatch $size.
 * Everything else starting with '$' is rejected ($where, $expr, $function, $accumulator, $jsonSchema, $text, ...).
 * {"$date": <int ms>} and {"$oid": "<24 hex>"} are converted to BSON date / ObjectId (only as operand values).
 * Field paths must be, or start with "<root>.", where root ∈ {raw, body, category, src_ip, content_type, size,
 * received_at, webhook_id}. Depth ≤ 32. Top level must be an object. */
#ifndef SIEM_NOSQL_H
#define SIEM_NOSQL_H

#include "common.h"
#include "bson.h"

/* On success *out is an initialised + finished BSON doc (caller bson_free()s it). On failure returns -EINVAL
 * (or -ENOMEM), *out is freed/zeroed, and err holds a short user-facing reason (e.g. "operator $where not allowed"). */
int nosql_filter_build(const char *json, size_t n, bson_t *out, char *err, size_t errn);

#endif
