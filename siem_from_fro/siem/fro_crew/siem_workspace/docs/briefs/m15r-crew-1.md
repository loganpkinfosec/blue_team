# M15-R crew-1 — review crew-2's /api/proctree (READ-ONLY review; edit nothing)
Read docs/briefs/m15-common.md first, then the PLAN.md M15 section (D69 + the Q-M15 decisions).

Review server/src/proctree.c, proctree.h, the proctree/schema parts of server/src/api.c (route, append_schema in
event_cb, index creation), and tests/proctree_test.c.

Look for:
1. Memory safety: bounds on every buffer and array (PT_IN_CHUNK arrays, key tables, the depth cap), integer overflow
   in size math, use-after-free / double free on error paths, schema refs released on every path (acquire/release
   balance), dbpool connection returned on every path.
2. Injection: every field path comes from the schema; client input is only the 24hex id; BSON built with builders;
   no $where/$regex/$expr from data; a key value from a body (uuid, host, seq) is used as a value, never as a key or
   path.
3. DoS: caps enforced (events_max, sib_max, act_max, 16 MiB store, response cap, maxTimeMS); a hostile body (huge
   arrays, a deep tree, a non-string uuid, a seq of the wrong type, a 1 MB uuid) cannot blow time or memory; an index
   exists for every query shape (descendants/siblings/parts/activity) given the partial filter {category:"endpoint"}.
4. Correctness against D69: host scoping (host_scoped), the seq-reset window, sibling de-duplication against
   descendants, truncated flags, the 400/404/422 bodies, and the response shape.
5. Whether tests cover each of these. Name any missing case.

You may build and run tests (make -C server test, ./build/proctree_test). The common rules apply: test collections
only; no restarts; zero emails.

Debrief: findings ranked by severity, each with file:line, a concrete failure scenario and a suggested fix. Say
"none" for an empty category. Do NOT fix; crew-2 owns these files.
