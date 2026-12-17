# M16-R crew-2 — wire the default nginx webhook in main.c + review crew-1's D71
Standing rules: docs/briefs/m16-common.md. You still own server/src/main.c (both modes this time).
1. main.c, siemd block (#ifndef SIEM_COLLECTOR), right after the auth_set_base_url/api_init check, add crew-1's setter:
     if ((rc = api_set_nginx_log_token(g_cfg.nginx_log_token)) != 0) { fprintf(stderr, PROG ": nginx_log_uri: %s\n", strerror(-rc)); return 1; }
   (adapt names to the real code; read api.h for the exact signature). Make sure the ensure step then actually runs at
   startup through api_ensure_indexes (read api.c; do NOT edit api.c — report any problem). Keep --check working.
2. Review (READ ONLY, report findings, do not edit) crew-1's M16 code: server/src/token.c token_validate_custom +
   token_from_uri, server/src/config.c nginx_log_* keys (+ config_wipe), server/src/api.c h_webhook_create token path,
   409 mapping, token_source, the D72 ensure, and that no path can log more than 6 token chars (incl. Mongo error
   text). Check against PLAN.md M16 D71/D72. Rank findings HIGH/MED/LOW with file:line and a concrete failure case.
Done: make all clean, make test ALL TESTS PASSED, verify-hardening passes; debrief = the main.c diff + findings.
