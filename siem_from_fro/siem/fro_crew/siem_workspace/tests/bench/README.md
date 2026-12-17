# ingest_bench

TLS keep-alive load generator for `POST /hook/<token>` (C, OpenSSL, pthreads, poll-based, one request in flight per connection).

    make -C tests/bench
    tests/bench/ingest_bench -t 8 -c 8 -d 15 -p json512 <token>     # run from repo root

Options: `-t` threads, `-c` connections per thread (total = t*c), `-d` seconds, `-p json512|json8k|text`,
`-H`/`-P` host/port (default 127.0.0.1:9443, siemd listen_port), `-C` CA file (default `deploy/certs/gaia.crt`), `-n` SNI/verified name (default `gaia`).
The server certificate is always verified against the CA file with a hostname check.

Output (the server closes each conn after 1000 requests with `Connection: close`; the bench honours it: the response counts, it reconnects, transport_err stays 0; at stop it drains in-flight requests, so 202 count == events delta): req/s, latency p50/p90/p99/max in microseconds (log-linear histogram, 64 sub-buckets per power of two,
no allocation per request), counts per HTTP status, transport errors and reconnects.

Get a token: log in with `admin_key` (POST /api/login `{"key":...}`), then POST /api/webhooks with header `X-SIEM-CSRF: 1`;
delete the webhook afterwards.

## purge by token (cleanup after bench runs)

    tests/bench/purge_events list                        # per-webhook_id counts (indexed); live=yes if the webhook still exists
    tests/bench/purge_events -n purge <token|webhook_id> # --dry-run: report what would be deleted
    tests/bench/purge_events purge <token|webhook_id>... # delete that webhook's events, 10k per batch

Run from repo root (reads `deploy/siemd.conf`, `-c conf` to override; credentials are never printed). Deletes filter by `webhook_id`
(indexed) and `_id`, so they are not collection scans. A token is resolved once to its webhook_id (`find` limit 1: unindexed, ~1 s on
1.8M events); pass the 24-hex webhook_id from `list` to skip that. Refuses webhooks that still exist, so delete the bench webhook first.
`count_events [conf] [coll] [token]` still counts.

## 4-core profile (target box 4 cores / 8 GB) — `run_4core.sh`

    make -C server && make -C tests/bench
    tests/bench/run_4core.sh [seconds]      # from repo root, siemd listen_port free, docker via `sg docker`

What it does: siemd under `taskset -c 0-3` with workers=4 scan_threads=4 (temp conf copy; deploy/siemd.conf untouched);
mongo container `docker update --cpus 4` (reset to all host cpus (docker update --cpus 0 does not clear the limit) on exit; compose already sets `mem_limit: 3g` and
`--wiredTigerCacheSizeGB 1.5`); the client runs on cores 8-23 (`taskset -c 8-23 ingest_bench -t 8 -c 8 -d 15 -p json512 <token>`).
It creates one webhook (alert_on_hit) and 3 enabled simple rules (`{ 61 64 6d ?? 6e }` and `login_failed` match every json512 event,
`no-such-string-4c` never), waits for the alert queue to drain, compares counts, then deletes the rules/webhook by id and purges
its events and alerts (`purge_events purge <wid>`, `purge_events -C alerts purge <wid>`). Counts before/after are printed.

Result (2026-11-26, dev host 40c/31G, limits above; two runs, 15 s each, 64 conns, 512 B):

| run | req/s | p50 | p90 | p99 | 202 / persisted | alerts (expected 2 per event) |
|---|---|---|---|---|---|---|
| 1 | 5888 | 8.2 ms | 24.8 ms | 43.0 ms | 88322 / 88322 | 165038 of 176644: counted before the queue drained, then rules deleted — script now waits |
| 2 | 5495 | 9.0 ms | 28.4 ms | 43.5 ms | 82433 / 82433 | 164866 = 164866 (drained in 16 s after the load) |

transport_err=0. Alerts lag ingest: the scan queue drains ~16 s after a 15 s run at this rate (alert inserts are the bottleneck
on 4 mongo cpus), never dropped (backpressure = inline scan). events 674 / alerts 61 before and after, identical.

Result after crew-1 task 11 (batched alert inserts: scan thread pops up to 64 queue items, one `mongo_insert_many` per round; same script, 2026-11-26):

| run | req/s | p50 | p99 | 202 / persisted | alerts / expected | drain after load |
|---|---|---|---|---|---|---|
| 1 | 4952 | 11.5 ms | 39.9 ms | 74285 / 74285 | 148570 = 148570 | 10 s |
| 2 | 4876 | 12.7 ms | 44.0 ms | 73140 / 73140 | 146280 = 146280 | 10 s |

Drain lag fell from ~16 s to 10 s, but req/s is about 12% below the per-insert numbers above: on 4 pinned cores the scan threads now compete with the ingest workers for CPU
instead of waiting on mongo. Counts are exact, transport_err=0, DB state identical before/after.
