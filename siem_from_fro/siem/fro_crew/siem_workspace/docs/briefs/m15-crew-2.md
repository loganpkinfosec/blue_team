# M15-A crew-2 — GET /api/proctree + indexes + "schema" on event JSON
Read docs/briefs/m15-common.md first.

Objective: implement D69 (as amended by the Q-M15 decisions) on the server.

You own (create or edit only these):
- server/src/proctree.c and server/src/proctree.h (new);
- server/src/api.c: the route { HTTP_GET, "/api/proctree", ROUTE_AUTH, ... }, index creation at start, and the
  "schema" field in event JSON;
- server/src/query.c (if that is where search rows are rendered): "schema" on search rows;
- tests/proctree_test.c (new), and the existing api/event tests if their expected JSON changes.

Contract:
- server/include/schema.h (written by Fro) is binding.
- crew-1 is implementing schema.c in parallel. Until it lands, link your test against a small stub defined INSIDE
  tests/proctree_test.c only (it can be removed later).
- Never edit schema.h, schema.c, config.c or main.c. crew-1 adds the config keys proctree_events_max 2000,
  proctree_sib_max 50, proctree_act_max 200 and proctree_window_s 600; read them through the config struct. If
  they aren't there yet, use #define defaults with a TODO and tell Fro.

Behaviour (PLAN.md D69):
- event=<24hex> is required.
  - Bad id → 400; missing → 404; not endpoint, unknown schema, no process model or no focus → 422
    {"error":"no_tree","schema":id|null}.
- Call schema_registry_maybe_reload() per request.
- Focus:
  - an exec line → its own self key (top-level uuid) if present, else the chain's depth-0 node key, found by
    fetching the exec's parts;
  - an activity line → its activity key.
- Scope every query to the event's webhook_id, and to body.<host path> = its host value when the event has one.
  Otherwise report "host_scoped":false.
- Every field path comes from the schema, never from the request. Build queries with BSON builders (no string
  concatenation into queries). No $where or $regex.
- Queries:
  - (a) parts of the focus exec: same group value, within ±proctree_window_s of the focus event's received_at,
    nearest cluster;
  - (b) descendants: {body.<chain>.<node_key>: focus};
  - (c) siblings: the same with the parent key (from the chain's depth-1 node), newest first, capped by
    proctree_sib_max, de-duplicated against (b);
  - (d) all parts of every exec found in (b) and (c);
  - (e) activity for every node key in view (all activity conds), capped at proctree_act_max per key and by
    events_max overall.
- Return events with {id, received_at (ms), webhook_id, body}. Body is the stored body document rendered as JSON;
  use the existing BSON→JSON path used by event JSON.
  - Response cap 4 MiB. Any cap hit → "truncated":{"parts":n,"descendants":n,"siblings":n,"activity":n}.
  - Response shape exactly as in PLAN.md D69, plus "host_scoped".
- Indexes at start (api.c init, where the others are created):
  - for each path from schema_index_paths(), create index body.<p>:1 named body_<p with dots as _>_ep, with
    partialFilterExpression {category:"endpoint"}, using mongo_create_index_partial;
  - also a compound {webhook_id:1, body.seq:1, received_at:1} for the parts lookup.
  - Use the same partial filter on every query so the planner can use the index: add category:"endpoint" to each
    filter.
  - Least privilege: createIndex only, no collMod.
- "schema": add "schema":"<id>"|null to the event JSON of GET /api/events, GET /api/events/{id} and POST /api/search
  rows. Detect only when category is endpoint and a body exists; otherwise null.
  - Cost: one detect per row. Keep it cheap: acquire/release once per response if the API allows, otherwise per row.
  - Measure the search cost difference and report it.
- Performance: one dbpool connection per request; projection limited to the needed fields; batch the (d) and (e)
  lookups with $in (chunks of ≤ 500 keys).

Verify, in tests/proctree_test.c:
- unit tests of the query builders (the exact BSON for each step);
- a live part against Mongo using test-only collections (see common rules): load crew-1's fixtures from
  tests/fixtures/linux_kp/ if present, otherwise your own few lines. Cover:
  - descendants found;
  - sibling cap;
  - two hosts on one webhook never mixing;
  - no-host legacy → host_scoped:false;
  - a seq reused after a reload, which must not merge;
  - activity attached by uuid;
  - truncation flags set when caps are hit;
  - 400/404/422 paths.
- Drop the test collections afterwards.
- The standard done checks.
