# M14 (crew-2) — move the front door to HTTPS on port 8080 (PLAN.md D67). FILES ONLY: the SIEM is shut down.
The user asked for nginx to use 8080 from now on. Read PLAN.md D67 (decisions are made there).
1. deploy/nginx/nginx.conf: `listen 8080 ssl;` replaces `listen 443 ssl;` and `listen 8443 ssl;` (drop both). Keep
   everything else (TLS, http2 settings if any, limit_conn, upstreams, D47 logging, WS). Update header comments.
   Note line ~61 (`Host $http_host` keeps the port so the D21 Origin check "https://"+Host works): with 8080 the Host
   is gaia:8080 and the Origin is https://gaia:8080, so check it still matches.
2. deploy/siemd.conf: base_url=https://gaia:8080 (keep mode 0600). server/src/config.c: default base_url
   https://gaia:8080. Check base_url_ok accepts a port, and that webhook URLs (api.c) come out as
   https://gaia:8080/hook/<token>. Fix config_test expectations if needed.
3. deploy/docker-compose.yml comments (network_mode host binds :8080 now). scripts/siem.sh (probe ports/URLs, the
   printed URL; it must not mention 443/8443 any more). scripts/gen_cert.sh: only if it bakes a port into anything
   (SANs are names, not ports, so probably no change). README.md: the URL and the run instructions, plus the
   recreate step: docker compose -f deploy/docker-compose.yml up -d --force-recreate nginx, then
   docker exec siem-nginx nginx -t.
4. web/mock.js: any hardcoded https://gaia URL → https://gaia:8080 (crew-3 is idle; this one-line touch is yours).
Don't touch notify.c or tests/*.sh (crew-1 does those in parallel). No restarts, no Docker (you have none).
Done = build clean, ALL TESTS PASSED, verify-hardening PASS, `siemd -c deploy/siemd.conf --check` OK, grep
showing no remaining 443/8443 references outside logs and historical notes, and nginx -t is NOT possible for you,
so say so (the user runs it).
