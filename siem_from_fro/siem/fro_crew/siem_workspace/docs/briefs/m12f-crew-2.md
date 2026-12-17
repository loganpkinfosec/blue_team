# M12-F (crew-2): review fixes before deploy
Read docs/reviews/m12-review.md (crew-3). No blockers. Fro decisions:
1. SHOULD-1 → FIX. PLAN amended: hook_batch_flush may call mongo_reconnect ONCE if the conn is closed BEFORE anything of the batch was sent (no duplicate risk). If the reconnect fails → today's 503s for the batch. Never reconnect+resend after bytes were sent (I4 stands).
2. SHOULD-2 → ADD TESTS in tests/ingest_batch_test.c (and ws_test if more natural): WS PENDING ordering with ping and close interleaved + close while pending; hostile insert replies (dup index, out-of-range index, missing n, n+nErr≠cnt) → all mapped safely, no OOB; multi-chunk split (batch > one OP_MSG chunk) incl. a per-doc error in chunk 2; flush-time reconnect (new #1) and db_ready reconnect after an I4 failure.
3. NIT-4 → FIX: a single event whose BSON exceeds the server doc limit (16 MiB minus overhead) must fail only that request (500/413, your choice, document it) without being sent; it must not fail the batch. Test it.
Other NITs: accepted, no change.
You own the same files as task 17 (hook.c/h, net.c, ws.c/h, mongo.c/h, config.c/h, main.c, tests/ingest_batch_test.c, ws_test if needed).
Done: build warning-free, make test ALL PASSED, verify-hardening PASS, ASan/UBSan clean for ingest_batch_test + ws_test. Short debrief.
