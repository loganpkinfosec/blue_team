# M16-F crew-3 — compose :ro + doc updates + one UI message
Standing rules: docs/briefs/m16-common.md. Files: deploy/docker-compose.yml, docs/nginx-log.md, web/app.js, web/mock.js,
your harness.
1. Compose: make the ./run/nginxlog bind mount read_only (crew-1 verified connect+send works on a ro bind of the dir).
2. docs/nginx-log.md: add (a) on this host uid 101 is also avahi — the allowed-uid filter alone would let it send; the
   0700 parent dirs are what stop it, so keep /home/user 0700; (b) pointing nginx_log_uri at an existing webhook reuses
   it unchanged, including alert_on_hit/email_on_alert — use a dedicated webhook; (c) the line cap is now 64 KiB;
   (d) the token in siemd.conf is a secret (file stays 0600).
3. UI: crew-1 is adding 503 {"error":"token_index_unavailable"} for user tokens when the unique index is missing.
   Show "Custom URIs are unavailable: the server cannot guarantee uniqueness right now" in createErr; mock it; test it.
Done: m16.sh/m13.sh/m15.sh green; make test still green; debrief with counts.
