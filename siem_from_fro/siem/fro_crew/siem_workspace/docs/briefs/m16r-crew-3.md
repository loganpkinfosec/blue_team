# M16-R crew-3 — cross-check the UI against the real C rules (READ ONLY on C)
Standing rules: docs/briefs/m16-common.md. You own only your web/ files and your harness.
1. Read server/src/token.c (token_validate_custom, token_from_uri) and server/src/api.c h_webhook_create (crew-1's
   final code). Generate a differential test: build a tiny C driver in your harness dir (/dev/shm/fro_crew/crew-3-uitest/,
   linked against server/build objects, NOT added to the repo Makefile) that runs both rule sets over the same ≥5000
   inputs (random + edge: lengths 42/43/44, every alphabet boundary, each last-char class, 15/16 distinct, URI forms,
   whitespace, unicode) and asserts the JS tokenFromUri/tokenWhy verdicts match C exactly. Fix only your JS if they
   differ; report any C behaviour you think is wrong instead of matching it blindly.
2. Confirm the 400/409 bodies the UI expects match what api.c actually sends (keys, reason strings).
Done: differential 0 mismatches (give the count), m16.sh/m13.sh/m15.sh green; debrief with results.
