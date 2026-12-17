# M12-R (crew-3): independent code review of crew-2's group-commit ingest — READ-ONLY
Read PLAN.md "M12" (D59, invariants I1–I9) and CREW_STYLE.md. Do NOT edit any file except your review notes in docs/reviews/m12-review.md (create it).
Scope (crew-2 changed): server/src/hook.c, include/hook.h (or src), server/src/net.c, server/src/ws.c, include/ws.h, server/src/mongo.c/.h (mongo_insert_many_ex), server/src/config.c/.h, server/src/main.c, tests/ingest_batch_test.c. crew-2's claimed invariant locations: I1 hook.c:359-368/396; I2 net.c:206 ring + pq_drain; I3 mongo.c:414 chunk_errs, hook.c:396-404; I4 hook.c:385-386; I5 hook.c:377-378, net.c:388,545; I6 hook.c:396-403; I7 net.c:182,248,432,572; I8 net.c:387-388; I9 hook.c:370.
Check, with file:line evidence, each of I1–I9 — and specifically:
 (a) Reconnect: after a whole-batch transport failure (I4) does the NEXT request reconnect (db_ready per request before queueing?) or can ingest stay dead? Any path where the flush uses a closed conn forever?
 (b) Memory safety: ticket (id<<12|slot) reuse/ABA, slot cleared on close vs a flush completing later, ring overflow, use of req->body after the request buffer is reused (scan_submit re-reads from the stored event — confirm the batch owns that memory until flush), batch arena/free on every path incl. worker exit.
 (c) Fairness/latency: can a conn starve, can a flush be delayed beyond max_wait_us, does idle loop spin (timeout 0) while nothing is due?
 (d) mongo_insert_many_ex reply parsing: writeErrors index bounds, nInserted+nErr==cnt check, oversized batch (16 MB/48 MB limits), chunking.
 (e) WS path: WS_PENDING ordering with control frames (ping/pong/close) interleaved; close while pending.
Rate each finding: BLOCKER (must fix before deploy) / SHOULD / NIT. Done = docs/reviews/m12-review.md + debrief listing blockers first. Keep it tight.
