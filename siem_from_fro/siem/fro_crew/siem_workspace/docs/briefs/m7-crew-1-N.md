# M7-N — nginx WebSocket passthrough + independent WS test client (crew-1)
Read first: CREW_STYLE.md (binding), PLAN.md section "M7" → "M7-N" and D41–D44 (the server contract you test against).

Objective A: deploy/nginx/nginx.conf `location /hook/` passes WebSocket upgrades to siem-collector:
proxy_http_version 1.1; `map $http_upgrade $connection_upgrade { default ""; websocket upgrade; }` (default "" so POST keepalive
to upstream is unchanged); proxy_set_header Upgrade/Connection; proxy_read_timeout and proxy_send_timeout 300s (> ws_idle_secs 120).
Keep the existing limit_conn / D37 / D38 behavior. Validate with `nginx -t` inside the container, then reload via scripts/siem.sh.

Objective B: NEW tests/ws_client.c — an INDEPENDENT RFC 6455 client written from the RFC, not from crew-2's server code (crew-2 is
writing server/src/ws.c in parallel; do not read it). TLS via OpenSSL with verification ON (`--cafile deploy/certs/gaia.crt`, no
bypass flag by default). Modes:
- default: connect wss://gaia/hook/<token>, send N messages, verify N in-order reply frames (each = the POST JSON body).
- `--abuse`: raw-frame cases asserting the D42 close codes: unmasked → 1002, RSV bit → 1002, unknown opcode → 1002, oversize → 1009,
  bad UTF-8 text → 1007, fragmented message reassembled OK, ping → pong same payload, unknown token → HTTP 404 (same as POST).
- `--bench`: msgs/s and p99 reply latency.
Token comes from argv or env, never printed beyond 6 chars.

Files you own: deploy/nginx/nginx.conf, NEW tests/ws_client.c. You do NOT own server/Makefile: put the exact build rule line
(same hardening flags as the rest) in your debrief and Fro forwards it to crew-2.

Definition of done: nginx -t OK and live reload; POST via https://gaia/hook/ still works (curl); client compiles warning-free with the
hardening flags. Run it live once crew-2's server is up (Fro will tell you), or if it is not up yet, report the client ready plus the
nginx result, and say so.
Debrief: files, test results, the Makefile line, then skipped/risk lines.
