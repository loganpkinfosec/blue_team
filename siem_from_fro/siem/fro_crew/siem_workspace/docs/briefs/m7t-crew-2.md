# M7-T backend — per-webhook transport (crew-2)
Read first: CREW_STYLE.md (binding), PLAN.md "D45" (the contract; follow it exactly). Builds on your M7-WS work.
- api.c: webhook create/update accept `transport` ("post" | "websocket", default "post", anything else → 400); list/get return it;
  `url` = https://gaia/hook/<token> or wss://gaia/hook/<token>. A transport change bumps the D9b epoch.
- Collector: the token cache entry carries transport (missing field = "post"); POST on a websocket hook or Upgrade on a post hook →
  the SAME 404 as an unknown token. One compare at lookup, no extra Mongo round trip.
- Tests: unit/e2e cases for both mismatches (byte-identical 404 vs unknown token), the default, the 400, and an epoch close 1008 when
  transport is edited under an open WS session.
Files you own: server/src/api.c, hook.c, ws.c, the webhook-cache code, tests you add. Not web/ (crew-3 does the form).
Done: make clean build, make test ALL PASSED, verify-hardening PASS, collector + siemd restarted via scripts/siem.sh, live check.
Debrief: changes, results, then skipped/risk lines.

## Also in this task (from Fro's review of M7-WS)
- Add crew-1's build rule to server/Makefile (not part of `make test`; add it to the default/all target so it is built):
  $(BUILD)/tests/ws_client: ../tests/ws_client.c | $(BUILD)/tests
  	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)
- Close frame from client: validate the code per RFC 6455 §7.4 (valid: 1000–1003, 1007–1011, 3000–4999; anything else incl.
  1004/1005/1006/1015 → close 1002) and the reason must be valid UTF-8 (else 1007). Today ws.c:134 echoes without a range check.
- Reject non-minimal length encodings (126-form < 126, 127-form < 65536) → 1002.
- Add ws_test cases for both. Content-Type heuristic for WS messages stays as is (Fro accepts; documented in PLAN.md).
- Stack is DOWN (host lost docker group; user fixing). If docker still is unreachable when you finish, report live steps as blocked.
