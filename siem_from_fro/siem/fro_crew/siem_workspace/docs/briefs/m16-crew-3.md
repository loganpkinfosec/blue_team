# M16-A crew-3 — UI custom URI field + nginx/compose config + user doc
Read docs/briefs/m16-common.md first, then PLAN.md "M16" (binding spec: D71 for the UI, D72 for nginx), then this.

Files you own: web/index.html, web/app.js, web/style.css, web/mock.js, deploy/nginx/nginx.conf,
deploy/docker-compose.yml, docs/nginx-log.md (new), your harness under /dev/shm/fro_crew/crew-3-uitest/.

1. Create-webhook dialog: optional "Custom URI (optional)" input. Accept a full URI (https://… or wss://…
   /hook/<token>) or a bare token; extract the token with the same rules as PLAN D71 token_from_uri and validate with
   the same rules as token_validate_custom (43 base64url, last char in `AEIMQUYcgkosw048`, >=16 distinct) BEFORE
   sending; show the reason inline (format / encoding / weak). Send {"token": "..."} only when non-empty. Handle 400
   bad_token (reason) and 409 token_taken with clear messages. Blank → today's behaviour. The result dialog shows the
   URL the server returns (unchanged format). List: a small neutral "custom" label when token_source == "user"
   (no colour semantics). mock.js mirrors the server (400/409 cases). No innerHTML/eval/inline handlers.
2. deploy/nginx/nginx.conf: add the siem_json log_format, the $siem_log_uri map and the syslog access_log lines
   exactly per PLAN D72 (http level + inside location /hook/). Keep every existing log line, the D47 error_log and the
   M14 :8080 listen. Mind escape=json and that $status/$msec/... are unquoted numbers; $upstream_status and
   $upstream_response_time can be "-" or lists, so they stay quoted strings. Check the map regex covers "/hook" and
   "/hook/..." and nothing else.
3. deploy/docker-compose.yml: bind-mount ./run/nginxlog → /run/siem-nginxlog (rw) on nginx; keep read_only, tmpfs,
   no-new-privileges. Note in the doc that the dir must exist before `up` and that the nginx worker uid (check the
   pinned image's nginx user: expected 101) must match nginx_log_uids.
4. docs/nginx-log.md: user steps — generate a token (`openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`), set
   nginx_log_uri=https://gaia:8080/hook/<token> in deploy/siemd.conf, mkdir deploy/run/nginxlog, recreate nginx,
   `docker exec siem-nginx nginx -t`, restart siemd + collector; what an event looks like; how to turn it off.
5. Harness: extend your UI tests against mock.js (valid custom token, each reject reason, 409, blank, pasted full URI,
   wss URI); run m13.sh and m15.sh too (no regressions).

Done: common "Done means" (C build/tests still pass — you change no C) + harness counts; debrief with a diff summary of
nginx.conf and compose.
