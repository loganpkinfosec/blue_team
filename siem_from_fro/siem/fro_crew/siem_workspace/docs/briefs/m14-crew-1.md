# M14 (crew-1) — port 8080: email links + test defaults (PLAN.md D67). FILES ONLY: the SIEM is shut down.
1. server/src/notify.c: drop the hardcoded "https://gaia/#" (LINK_BASE) and "https://gaia/" (digest Review line,
   test email body). Build them from g_cfg.base_url (now https://gaia:8080; trailing '/' tolerated), e.g.
   <base>/#alert/<id>, <base>/#alerts/rule|hit/<id>, <base>/. Keep header-injection safety (base_url is validated
   config, but don't put it in headers). Update tests/notify_test.c to assert links follow base_url (two values).
2. Test defaults → https://gaia:8080: tests/e2e.sh (SIEM_BASE default, and the m6i B2=https://gaia:8443 legacy-port
   case: 8443 is dropped in D67, so remove or rewrite that check to expect 8443 refused, but only if you can do so
   without docker; otherwise make it skip with a note), tests/emfile_test.sh, tests/ingest_verify.sh,
   tests/ws_client.c defaults/--connect examples, and any other tests/*.sh with gaia URLs.
Don't touch nginx.conf, siemd.conf, config.c, scripts/, README, web/ (crew-2 does those in parallel).
No restarts, no Docker, no real email.
Done = build clean, ALL TESTS PASSED (notify_test incl. the base_url cases), ASan clean for notify_test,
verify-hardening PASS, `bash -n` on every edited script.
