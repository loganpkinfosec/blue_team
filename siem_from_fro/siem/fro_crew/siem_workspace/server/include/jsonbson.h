/* jsonbson.h — JSON tree → BSON conversion. CONTRACT OWNER: Fro. IMPLEMENTER: crew-2 (server/src/jsonbson.c).
 * Used by the ingest path to store a parsed copy of JSON webhook payloads in events.body. */
#ifndef SIEM_JSONBSON_H
#define SIEM_JSONBSON_H

#include "common.h"
#include "json.h"
#include "bson.h"

/* Append the JSON value `v` to the open builder `out` under `key`.
 *   object → embedded document, array → BSON array ("0","1",...), string → utf8,
 *   bool → bool, null → null, number → int64 if integral and |x| <= 2^53, else double.
 * Key policy (Mongo safety): object keys that are empty, start with '$', contain '.', or contain
 * NUL are NOT stored; such members are skipped and *skipped_keys is incremented.
 * Depth is bounded by the JSON parser (64); conversion must not recurse beyond that.
 * Returns 0, or <0 (-ENOMEM, -EINVAL on builder error). Does not call bson_finish(). */
int json_to_bson_append(bson_t *out, const char *key, const json_val *v, size_t *skipped_keys);

#endif
