# M16-F crew-1 — fix crew-2's review findings in api.c (D71/D72)
Standing rules: docs/briefs/m16-common.md. Files: server/src/api.c, server/src/api.h, tests/webhook_custom_test.c.
Findings (crew-2, M16-R) and Fro's decisions:
1. MED api.c:247-277 — ensure never retried. FIX: record the ensure result; worker 0 retries it on its next tick with
   backoff (e.g. 5 s → 60 s) until it succeeds; index success must not mask an ensure failure.
2. MED existing webhook with that token is reused as-is. DECISION: never modify it, but log one WARNING at start when
   the existing doc has alert_on_hit or email_on_alert true, or a name other than "nginx access log"
   ("nginx log webhook: present (<6>…) WARNING alert_on_hit=on email_on_alert=on: every nginx request hits it").
3. LOW Mongo error text echoes the full token: after any ensure (and create) failure, scrub the connection's last
   error (ping or explicit clear) before anything can log mongo_last_error. Test that no logged text contains >6
   token chars after a forced failure.
4. LOW token_unique index failed → duplicate user tokens possible. FIX: if the token_unique index is not confirmed
   built, refuse user-supplied tokens with 503 {"error":"token_index_unavailable"} (generated tokens unchanged).
   Tell me in the debrief the exact body so crew-3 can add it to the UI.
Done: make all clean, make test ALL TESTS PASSED, verify-hardening passes; debrief with per-finding status + counts.
