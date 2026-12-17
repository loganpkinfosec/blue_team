# M7-V — live WebSocket verification (crew-1)
The stack is UP (started by the user at 12:27, M7 build: WS ingest + D45 transport; NOT M8). https://gaia resolves. Do NOT restart or
edit anything (no code edits in this task); Docker is still unavailable to you and me.
1. Log in via the API (admin_key from deploy/siemd.conf; never print it; same-origin/CSRF rules as tests/e2e.sh does it) and create
   two webhooks: one transport "websocket", one "post" (name prefix "m7v-").
2. server/build/tests/ws_client (rebuild with `make -C server` if missing) against wss://gaia/hook/<ws-token> with --cafile
   deploy/certs/gaia.crt: default (N=100), --abuse, --bench. Also: Upgrade on the POST hook → 404 byte-identical to unknown token;
   POST on the WS hook → same 404; POST on the POST hook → 202.
3. Check deploy/run/collector.log for any token longer than 6 chars (should be none).
4. Delete both m7v- webhooks (and their events if the API offers it; otherwise list what was left behind).
Debrief: pass/fail per item with numbers (bench msgs/s, p50/p99), any mismatch with D41–D47, then skipped/risk lines.
