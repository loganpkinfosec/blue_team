# WS-BENCH (crew-1): WebSocket ingest throughput benchmark (user request)
Live stack https://gaia (nginx L7 → siem-collector :9444 → Mongo). Your ws_client lock-step result earlier: 1192 msg/s, p50 0.75 ms, p99 2.23 ms (1 conn, lock-step). Now measure CAPACITY.
You own tests/ws_client.c (extend it, e.g. a --bench mode) or a new tests/ws_bench.c (+ Makefile entry under tests only; tell me which Makefile lines you touched). C only, own WS framing (reuse ws_client code), OpenSSL for TLS.
Measure, each for a fixed duration (e.g. 15 s) after a short warm-up, on ONE new websocket webhook "wsbench" you create (no rules on it):
- connections C ∈ {1, 8, 32, 128}; pipelined with an in-flight window W ∈ {1, 32} (W=1 = lock-step); payload 256 B JSON (plus one run at 4 KiB with C=32,W=32)
- both through nginx (wss://gaia/hook/…) and direct to the collector (wss://127.0.0.1:9444/hook/…, Host gaia, gaia.crt) to show nginx's cost
Report a table: C, W, size, path, msgs/s, MB/s, latency p50/p99/p99.9 (send→ack per message), errors/closes. Plus collector + siemd CPU% (from /proc/<pid>/stat deltas; pids in deploy/run/*.pid) and the bottleneck you believe it is (TLS, collector, Mongo insert, nginx) with evidence.
Limits: cap total messages at ~500k across all runs (it all lands in Mongo); stop a run early if errors > 1%. Don't print tokens/admin_key. No daemon restarts, no config changes. Delete the wsbench webhook at the end and report its ObjectId and total messages sent (its events remain; purge is the user's decision).
Done: debrief with table + bottleneck analysis + the exact command lines to reproduce + skipped/risk.
