# M12-V (crew-1) — live verification of M12 batched ingest + M10-R2 TTL fix

Deployed 2026-12-15: siemd 945618, collector 945650 (pid files updated). siemd.log shows
"alerts archive TTL: 30 days (converted)". Config: ingest_batch_max_docs=256, max_bytes=4 MiB, max_wait_us=2000.

## Objective
Prove the live system end-to-end after the batching deploy, through https://gaia (nginx), not just direct.

## Do
1. `tests/e2e.sh` against live https://gaia: full run, including the m9, m10 and archive-policy cases
   (expect GET /api/archive/policy -> {"retention_days":30}). Report pass/fail counts and any failures with the reason.
2. `tests/ingest_verify.sh` verify mode via nginx AND direct (:9444): acked == stored, 0 dups, 0 errors.
3. A short bench via nginx only (the nginx rows you did not have in M12-B): ws + post, C32W32 and C1W1, with
   SECS long enough that rows don't finish in under 1 s. Report msg/s, p50, p99 and the error count. Respect
   nginx limit_conn 64/ip.
4. Confirm the TTL index exists on alerts with expireAfterSeconds=2592000 and its partial filter on closed alerts,
   via the API/dbsock or the test helpers you have (no Docker access; if it can't be checked without Docker, say so).
5. Clean up: delete every test webhook/rule you create. Leave the events (purge is a separate user decision);
   report how many you added.

## Files you own
tests/e2e.sh, tests/ingest_verify.sh, tests/ws_client.c (fixes only, if a test is wrong rather than the server).
Do NOT edit server/ or web/. If you find a server bug, report it with repro steps; don't fix it.

## Constraints
Never print admin_key, mongo passwords or full webhook tokens (≤6 chars). Don't restart the daemons.
Don't touch nginx/docker.

## Done = debrief with
e2e counts; verify results (nginx + direct); a bench table; TTL index state; test events added; any anomalies in
deploy/run/{siemd,collector}.log since the restart (token-redacted).
