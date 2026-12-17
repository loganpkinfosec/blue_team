# M12-B (crew-1): before/after benchmark + acked==stored on crew-2's batched build — scratch collector only
Read PLAN.md "M12" and the WS-BENCH + M12 harness lines, and CREW_STYLE.md. Your harness: tests/ingest_verify.sh, tests/ws_client.c (--pipe/--post/--log).
Build crew-2's code into your own dir (make -C server BUILD=build-crew1 ...). Start a SCRATCH siem-collector from that build on 127.0.0.1:19444 (precedent: M7-C test collector on :19444 — use a temp copy of deploy/siemd.conf with collector_port=19444, never edit deploy/siemd.conf). Do NOT touch the live daemons (:9443/:9444) or nginx.
Runs (CAP=20000, SECS=15 per row; Fro approved ≤160k events total across both builds):
 OLD = live collector :9444 (current code), NEW = scratch :19444. Rows for each: ws direct C1 W1, ws direct C32 W1, ws direct C32 W32, post direct C32 W32. (nginx rows not possible for NEW — skip.)
 Every row via ingest_verify.sh: acked == stored, 0 dups, 0 no-reply.
 Plus NEW with ingest_batch_max_docs=1 (kill switch) for ws direct C32 W32 — should match OLD.
Report a table (msg/s, p50/p99/p99.9, collector% / mongod% CPU, PASS/FAIL), speedup vs OLD, and whether the M12 targets are met (≥3× at C32 W32 direct; lock-step p50 ≤ OLD+0.2 ms). Stop the scratch collector at the end, delete test webhooks (print ObjectIds only), report total events written. Debrief + skipped/risk.
