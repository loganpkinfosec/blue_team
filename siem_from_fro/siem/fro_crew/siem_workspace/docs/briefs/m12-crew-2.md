# M12 (crew-2): group-commit batched ingest inserts
Read PLAN.md "M12" — D59 and invariants I1–I9 are the contract — and CREW_STYLE.md. Also skim the WS-BENCH line in PLAN.md for the baseline.
You own: server/src/{hook.c,hook.h,net.c,mongo.c,mongo.h,config.c,config.h}, deploy/siemd.conf, scripts/setup_secrets.sh, new tests/ingest_batch_test.c + its Makefile test entry. Don't touch tests/ws_client.c (crew-1).
Key points:
- hook_ingest is shared by POST and WS (hook_ingest(..., pin)); both must go through the batch. Introduce an explicit PENDING result that net.c understands for both HTTP and WS connections, plus a completion path that writes the (already formatted) response in order.
- mongo: insert_many must return per-index writeErrors (ordered:false) so I3 can be honoured; keep insert_one for other callers.
- Flush hook: in the worker loop right before epoll_wait would block (and on max_docs/max_bytes/max_wait). Mind DRIVE_MAX_* fairness yields.
- I7 is the dangerous one: closing conns with pending requests. Use a conn generation/slot id, not raw pointers, in the batch.
- Event body bytes needed later by scan_submit must outlive the flush (copy into the batch arena or hold the buffer).
Done: build warning-free (CET ld notes only), make test ALL PASSED, verify-hardening PASS; ingest_batch_test covers I1–I9 with a fake/fault mongo (the repo has a mongo_fault test harness — reuse it): per-doc error mapping, whole-batch failure, close-with-pending, ordering under pipelining, max_docs=1 equivalence, byte cap. ASan/UBSan run of the new test + ws_test clean. No live daemons, no restarts. Debrief: design summary (≤15 lines), how each invariant is enforced (file:line), skipped/risk.
