# M12-R — review of crew-2's group-commit ingest (D59)
Reviewer: crew-3, 2026-12-14. Read-only; nothing built or run by me (Fro already verified build/tests). Paths are server/src unless noted.

## Verdict: no BLOCKER found. 2 SHOULD, 5 NIT.

## Invariants
| | Status | Evidence |
|---|---|---|
| I1 ack-after-durable | OK | hook.c:359-368 queues and returns PENDING with no response; 202 is built only in flush when t_berr[i]==0 (hook.c:396-404). t_berr starts at -EPIPE (385). chunk_errs sets 0 only after ok==1, no writeConcernError, valid `n`, and n+nErr==cnt (mongo.c:419-438). map_code never returns 0 (mongo.c:129), so a writeError without a code is still an error. |
| I2 order | OK | obuf/pend_push put later output behind the pending entry (net.c:206-227). on_done fills the oldest non-done entry (250). Flush calls done() in arrival order (hook.c:395-407). pq_drain moves only done head entries (229-240). |
| I3 per-doc errors | OK | writeErrors index bounds and duplicates are checked (mongo.c:430). The doc gets db_fail, which is the same mapping as inline db_error (hook.c:70-78). |
| I4 whole-batch failure | OK | Transport error: roundtrip drops the conn (mongo.c:232) and errs_fill marks the rest (469). No retry. Test: ingest_batch_test.c:265-280. |
| I5 triggers | OK | full: net.c:388. idle/due: net.c:544-546. hook.c:377-378. |
| I6 side effects | OK | Body bytes are re-read from the batch-owned bson `raw`/`raw_bin` (hook.c:402-403). build_event always writes one of them (hook.c:129-130). ev is freed after done() (409). |
| I7 closed conn | OK | ticket = id<<12\|slot. conn_close NULLs the slot (net.c:182). on_done checks slot, id and state (247-248). id is a per-worker counter that never repeats. Conns are freed only in reap; ones still on the ready list are kept (reap, 186-195). At worker exit, the flush runs before the conns close (572), and tick(final) frees the arena (hook.c:242-247). |
| I8 bounds | OK | npend ≤ DRIVE_MAX_REQS and pq_n+2 ≤ PQ_MAX (36) are checked before every step (net.c:387). The batch is flushed when full, before more parsing (388). Bytes can overshoot by one doc (≤ ~2×max_body), which chunking absorbs. |
| I9 kill switch | OK | g_bmax==1 → inline insert_one (hook.c:359, 370). Test at :225. |

## (a) Reconnect
Ingest does not stay dead. db_ready runs on every request, cached token or not (hook.c:260), and reconnects a closed conn, so nothing is queued on a conn that was dead at queue time. After an I4 failure the conn is closed, and the next request reconnects. The flush itself never reconnects (hook.c:386).
- **SHOULD-1:** the conn can still close between queue and flush. For example, hc_flush from worker_tick (main.c:94) or a later request's failed webhook find can drop it. The whole batch then gets 503s that one reconnect would have saved. Nothing was sent yet, so a single `mongo_reconnect` in hook_batch_flush when `!mongo_is_open(db)` has no duplicate risk. PLAN says "reconnect logic unchanged", so this is Fro's call.

## (b) Memory safety
I found no UAF, ABA or overflow.
- Ring: PQ_MAX=36. Each step adds at most 2 entries (obuf + pend_push, which reuses an empty done tail). A ws_idle obuf failure → close.
- If pend_push fails after a bind (cannot happen given the 387 check), the conn closes and the ticket misses. Safe.
- req->body/WS msg buffers are not used after hook_ingest returns. The batch keeps its own copy inside the event BSON.
- Arena: calloc'd once per thread (hook.c:313-322) and freed in tick(final).

## (c) Fairness / latency
- Idle loop: epoll timeout is 250 ms only when the batch is empty after the check. Flush always empties it (hook.c:411), so there is no spin and no stuck batch.
- Conns parked at the cap or close_after resume only through on_done → ready_push. This is correct under EPOLLET because every pending entry belongs to the next flush.
- **NIT-1:** max_wait_us is checked only at the loop top. One iteration (256 events × 16 reqs) can exceed 2 ms under load.
- **NIT-2:** while retry_accept (EMFILE) is set, idle=0 plus the 20 ms nanosleep (net.c:563) delays the flush to max(max_wait, ~20 ms).

## (d) mongo_insert_many_ex
- Index bounds and duplicates, n range, n+nErr==cnt: OK. Chunking is at 100000 docs / max_msg-4096. A single oversized doc goes alone and gets -E2BIG before send, with the conn kept.
- **NIT-3:** chunk_errs can return -EPROTO after filling part of e[]. Then the whole chunk is failed, including docs that really were inserted. This is the safe direction for I1, but the client may retry and create duplicates.
- **NIT-4:** with max_body near its 16 MB maximum, an event (raw + parsed `body`) can exceed 16 MB. I have not verified whether mongod rejects only that doc (a writeError, fine) or the whole OP_MSG (ok:0 or drop, which fails the whole batch). Default max_body is 1 MB, so this is unreachable today.
- **NIT-5:** if a later chunk drops the conn, docs with per-doc errors in an earlier chunk get 503 instead of 500, because db_fail checks is_open at completion time (hook.c:72). Unreachable at ≤1000 docs / 16 MB.

## (e) WS
OK.
- Pong, client close echo, 1008 HOOK_GONE and idle ping/1001 all go through obuf, so they queue behind a pending ack in order (ws.c:131-160, net.c:390-397, 529).
- Close while pending: close_after is set and input stops. Linger starts only after pq_n==0 (net.c:376, 383-384), so the ack goes out before the close echo.
- A peer that vanishes is covered by I7.
- Pong waits up to one flush for a pending ack. RFC 6455 allows this.

## Tests
- **SHOULD-2:** the tests do not cover these paths:
  - the WS PENDING path, including ping or close interleaved with a pending ack;
  - hostile insert replies: duplicate or out-of-range index, missing `n`, n+nErr≠cnt;
  - multi-chunk splitting;
  - reconnect through db_ready after I4. The test opens a fresh conn by hand (ingest_batch_test.c:283-285).
