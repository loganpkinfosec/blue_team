# M12 (crew-1): ingest verification harness (acked == stored) + bench runner
Read PLAN.md "M12" (D59, I1–I9, targets) and the WS-BENCH line, and CREW_STYLE.md.
You own: tests/ws_client.c and a new tests/ingest_verify.sh. crew-2 is implementing batching in server/src right now — don't touch server/src or the Makefile (if you need a Makefile entry, tell me the exact lines).
Do:
1. ingest_verify.sh: creates a fresh test webhook (POST and websocket variants), drives N messages (ws_client --pipe for WS; a parallel curl/keep-alive or ws_client-like POST driver for POST — your choice, C or bash), counts ACKS client-side, then counts STORED events for that webhook via the API (whatever endpoint gives an exact count/listing for a webhook) and asserts acked == stored, no duplicates (each message carries a unique seq; verify the set), and that any non-ack got an error status (never a silent drop). Deletes the webhook at the end and prints its ObjectId (never tokens).
2. A bench runner mode that reproduces the WS-BENCH table rows: direct C∈{1,32} W∈{1,32} 256 B, nginx C=32 W=32, and one POST row — so before/after numbers are comparable.
3. Validate the harness NOW against the live old collector (:9444 direct and https://gaia) at small volume (≤ 30k messages total): it must pass, and record baseline numbers.
Later (separate task, after crew-2 finishes) you'll run it against the new build on a scratch collector :19444.
Done: bash -n / build OK, live baseline run PASS with numbers, exact commands. No daemon restarts, no config edits. Debrief + skipped/risk.
