# M7-WS — WebSocket ingest in siem-collector (crew-2)
Read first: CREW_STYLE.md (binding), PLAN.md section "M7" → "M7-WS" (D41–D44 are the contract; follow them exactly), and D29/D34/D9b.

Objective: offer WebSocket ingest as an alternative to POST on the same webhook URL: `wss://gaia/hook/<token>`.
Ingest stays independent of the SIEM (lives in siem-collector, not siemd) and stateless per connection, so N collector replicas
behind a future L7 LB (k8s/nginx, NOT now) work unchanged.

Key points (full detail in PLAN.md D41–D44):
- Own RFC 6455 implementation in NEW server/src/ws.c + server/include/ws.h. SHA-1 via OpenSSL EVP; reuse the existing base64.
- Handshake on GET /hook/<token> with Upgrade; unknown token = the SAME 404 as POST (no oracle). No subprotocols/extensions.
- Frame rules and close codes per D42 (unmasked/RSV/unknown opcode/bad 64-bit len → 1002, oversize → 1009, bad UTF-8 → 1007).
- D43: refactor hook.c so POST and WS call ONE ingest function (parse/insert/scan/hit_count). Every data message = one event,
  answered in order by one text frame = the exact JSON body POST would return. Webhook deleted/changed (D9b epoch) → 1008.
- D44: inside the existing per-worker epoll loop, DRIVE_MAX budget, idle ping at ws_idle_secs/2, close 1001 at ws_idle_secs
  (new conf key, default 120: config.c/h + deploy/siemd.conf + scripts/setup_secrets.sh if it writes conf), counts against max_conns_per_ip.
- Q7a (open with the user): per-webhook transport choice may come. Put the token lookup so a transport check slots in with one line;
  do NOT add the field now.
- Never log tokens beyond 6 chars.

Files you own: NEW server/src/ws.c, server/include/ws.h, tests/ws_test.c; server/src/hook.c, net.c / http.c (upgrade hand-off only),
config.c/h, deploy/siemd.conf, server/Makefile. crew-1 is writing tests/ws_client.c in parallel and will send you ONE Makefile rule
line through Fro: add it when it arrives. Do not touch web/ or deploy/nginx/.

Definition of done:
- tests/ws_test.c: accept-key RFC 6455 §1.3 vector; frame parser incl. every D42 close code; fragmentation; oversize; masked/unmasked.
- `make -C server` clean with all hardening flags (no new warnings); `make -C server test` ALL PASSED; `make -C server verify-hardening`
  PASS on siem-collector; one ASan run of ws_test + the POST path.
- Restart siem-collector via scripts/siem.sh and show a live wss round trip (curl/openssl s_client or a tiny throwaway is fine; crew-1's
  client will cross-check later). POST ingest still works (tests/e2e.sh).
Debrief: files + what each does, test output summary, the ingest-function signature, then skipped/risk lines.
