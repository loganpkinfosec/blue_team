# M13-P (crew-1) — the daily email cap must survive restarts (notify.c and notify_test.c are yours again)
Bug found live: after a restart, GET /api/notify/status sent_last_day went from 2 to 0, so the D65 safety cap
(notify_max_per_day=450 rolling 24 h) resets on every restart. The real count today is 3.
Fix: persist every SMTP send attempt (digests AND tests) in a small collection notify_log {_id, at: date, kind:
"digest"|"test", to_hash? (do NOT store the address in clear if you don't need it; a count is enough), ok: bool}, with a
TTL index of 2 days on `at`. At mailer start, and for status, sent_last_day = count(at > now-24 h). Keep an in-memory
cache, but seed it from the DB at start. If the DB is unavailable at start, fail SAFE: assume the cap is reached until
the count can be read (log once). Also add a rolling last_sent_at/last_error that survive restarts if cheap.
The Mongo app role: check that it can create this collection and its indexes (createIndexes on new collections worked
before for alerts/events). Do NOT ask for extra privileges such as collMod (least privilege, D57 lesson).
Also while there: use oid_short() from hook.h (last 6 hex digits) for any shortened ids notify.c logs (crew-2's
suggestion, for consistent logs).
Files: server/src/notify.c, include/notify.h, tests/notify_test.c (index creation: api.c's index table is crew-2's,
so create the notify_log indexes from notify.c at mailer start, or tell me if that doesn't fit).
Tests: a restart simulation (seed N rows → status shows N; at the cap → pending stays pending), the DB-down-at-start
fail-safe, TTL index present. No real email (fake SMTP only), never read deploy/smtp.secret, no restarts.
Done = build clean, ALL TESTS PASSED, notify_test ASan/UBSan clean, verify-hardening PASS.
