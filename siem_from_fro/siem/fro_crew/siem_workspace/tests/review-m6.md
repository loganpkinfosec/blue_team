# M6-X review (crew-1, read-only)

Scope: server/src/alerts_api.c, mongo_delete_many (mongo.c), alert routes in api.c; web/app.js Rules basic-v2 + Alerts
delete UI against the real D36 backend; web/mock.js validation. No files changed except this one.

## Important

### I1. GET /api/alerts never returns `offset`, so the UI never shows it on the live server
- server/src/api.c:710-754 (`alert_cb`, owned with h_alerts) reads and emits a fixed set of fields, and `offset` is not one of them.
  scan.c now stores `alerts.offset` (int64, D36), mock.js:24 serves it, and app.js:733 displays it when it is present.
- Failure: on the real server, the alert line in the event view always lacks ", offset N". The mock harness passes, but live does not.
- Patch (api.c alert_cb):
  ```c
  int64_t off = -1;                                   /* with the other locals */
  else if (!strcmp(it.key, "offset")) (void)bson_iter_as_int64(&it, &off);   /* in the key loop */
  /* before the notify append: */
  if (!rc && off >= 0) { rc = buf_append_str(&c->out, ",\"offset\":"); if (!rc) rc = append_i64(&c->out, off); }
  ```
  NoSQL sweep alerts have no offset, so they keep omitting it. app.js needs no change.

### I2. A large bulk delete can report 503 "database unavailable" even though it deleted the alerts
- server/src/alerts_api.c:115-117 sends one `delete` with limit 0 and waits on the connection's 5 s timeout (main.c:44,
  mongo.c:203). A filter on `category` and/or `matched_at` has no matching index: the only alerts index is
  {notify, matched_at} (api.c:1244), so with no `notify` prefix the delete scans the whole collection.
- Failure: with millions of alerts, Mongo takes longer than 5 s and we get -ETIMEDOUT. db_error maps that to 503 and the
  connection is dropped, but Mongo keeps deleting. The UI shows "Delete failed: database unavailable" (app.js:1016), the
  user retries, and the retry deletes the rest or gets `{"deleted":0}`.
- Patch, either option:
  - (a) Add the index `{ "alerts", "matched_at", { "matched_at" }, { -1 }, 0, NULL }` in the api.c index table. Map
    -ETIMEDOUT in alerts_delete_bulk to 504 with the message "delete may still be running; reload to check".
  - (b) Delete in batches. This is more code, so I recommend (a).
  Low likelihood at current volumes, but the operation is destructive and the error says the opposite of what happened.

## Nits

### N1. mock.js error messages differ from the real ones
- web/mock.js:183 returns "basic rule needs 1..16 present and 0..16 absent strings". The real server returns
  "need 1..16 present and 0..16 absent terms", or "present: at most 16 terms" for more than 16.
- mock.js:185 returns "present[i]: bad pattern". The real reason comes from compiling the term, e.g.
  "present[0]: pattern needs at least one literal byte".
- mock.js:181 `okT` accepts some terms the real server rejects: `{ ?? ?? }` (all-wildcard hex), `{ 41` (unclosed brace), and
  terms over 1024 bytes that are under 1024 UTF-16 units. It also rejects some the real server accepts: `{`-prefixed text
  that the real compiler treats as hex is validated differently.
- Impact: none on the UI flow. app.js shows `message` verbatim (errText, app.js:48), and the format
  `{"error","message"}` is the same (http.c:343). The harness proves that the message is *displayed*, not what it says.
  No patch needed. Optional: copy the real strings into mock.js.

### N2. UI length limits count characters, the server counts bytes
- app.js:903 `maxLength = 1024` (UTF-16 units) and app.js:950 `charLen(name) > 128` (code points), against
  rules.c RULE_TERM_MAX_B 1024 bytes and api.c NAME_MAX_B 128 bytes.
- Failure: a 600-character Cyrillic term passes the UI but gets a 400 "present[0]: ..." (shown correctly). A 100-character CJK name
  gets the generic 400 "invalid rule definition", which doesn't say the name is too long.
- Patch (optional): measure with `new TextEncoder().encode(s).length` in the name and term checks.

### N3. Bulk delete with from == to
- alerts_api.c:66 rejects from >= to, which matches the search contract (M6-T). The UI can't hit it: `to` is the minute
  plus 59 999 ms (app.js:1004), so from < to whenever from ≤ to by minute. A direct API caller who wants a single
  millisecond gets a 400. No change needed. Recorded here because D32 made `to` inclusive.

## Checked, no issue
- alerts_api.c:
  - Filter: `category $in` (1-5 known categories, using the rules_cat_bit enum) and `matched_at {$gte from, $lte to}`, per D32.
  - Validation: at least one of categories/from/to is required; unknown fields → 400; only integer ms in [0, 4e15] (NaN and
    fractions rejected); body size 1..4096; a query string → 400.
  - The category strings are copied into the BSON before json_free.
  - Id parsing: bson_oid_from_hex must consume exactly the rest of the path, so `/api/alerts/<24hex>/x` and `DELETE /api/alerts/delete`
    → 400. Zero deleted → 404.
  - Errors: db_ready → 503, transport errors → 503, other errors → 500, -ENOMEM passed through.
- mongo_delete_many: the reply's `n` must be present and an int (otherwise -EPROTO). writeErrors and writeConcernError are checked in
  the reply check (mongo.c:137-158). `deleted` is required.
- Routes (api.c:1276-1277): both ROUTE_AUTH. router.c:115 auth_check covers the session and the Origin/CSRF check (<0 → 403),
  the same as the webhook delete. An exact path beats a prefix, so POST /api/alerts/delete is not shadowed.
- app.js Rules:
  - POST body is `{name, mode:"basic", present:[..], absent:[..], categories:[..], enabled}`. The real h_rule_create accepts exactly
    this, including `categories:[]` and `absent:[]`. Empty rows are dropped, and at least 1 present term is enforced on the client.
  - 201 handling and the 400 `message` display are correct.
  - The list renders `present`/`absent` for basic rules and `pattern` for legacy simple/hex/nosql rules. That matches rule_list_cb.
  - MODES has basic/simple/hex.
- app.js Alerts:
  - Per-row delete: confirm with rule name + time, then `DELETE /api/alerts/<encoded id>`, then reload.
  - Bulk: from = minute floor, to = minute + 59 999 (D32). The confirm lists the filters and says "inclusive" and "cannot be undone",
    and the button is disabled while the request runs.
  - All data goes in through textContent or el()/createTextNode. The only "innerHTML" in app.js is in a comment (line 2).

Skipped: no browser or live run (read-only task, live server not touched). I did not re-check the parts of
`errText`/`jsonOrThrow` and the CSRF header path in `api()` that are unchanged since M5.
