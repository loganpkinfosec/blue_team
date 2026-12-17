# M13-F (crew-2) — two small follow-ups (NOT deployed until the user approves a restart)
1. Remove the weak fallbacks now that crew-1's notify.c is linked in both binaries: notify_addr_ok in
   server/src/rules.c (~536) and notify_status/notify_test in server/src/api.c (~1454). Include notify.h instead.
   Both binaries must still link (nm shows T for all three).
2. The alert list JSON (api.c alert_cb, GET /api/alerts) renders email_state but not email_at / email_attempts /
   email_err. Add email_at (ISO, only when set), email_attempts (only when set) and email_err (only when set, already
   short and without secrets). Same for the single-alert response if there is one.
   Add the checks to your existing alerts_api_test (or hit_alert_test).
Files: server/src/rules.c, server/src/api.c, the tests above. Do NOT touch notify.c/smtp.c (crew-1), tests/e2e.sh
(crew-1 is editing it now), or web/.
Never restart the live daemons; never read deploy/smtp.secret; never call /api/notify/test.
Done = build clean -Werror, ALL TESTS PASSED, make -C server verify-hardening PASS, nm check output in the debrief.
