# M17-W crew-2 — nginx log feed end to end on m17-target (D72, never yet run live)
Standing rules: docs/briefs/m17-common.md. Use the REPO as siem_src again (this also restores main.c; expect one rebuild).
1. Generate a fresh test token (openssl recipe) INSIDE your harness (0600 file; never print >6 chars). Put
   siem_nginx_log_uri: "https://gaia:8080/hook/<token>" in your encrypted test vault (as the README says), run.
   Expect: siemd log "nginx log webhook: created (<6>…)", collector log shows the nginx listener up, socket
   {{siem_root}}/deploy/run/nginxlog/nginx.sock exists mode 0666 owned by siem, nginx container log has NO more
   "send() to syslog failed". 2nd run changed=0.
2. Make 3 requests through nginx inside the target (GET /, GET /api/webhooks without login → 401, POST to
   /hook/<a random well-formed token> → 404). Within ~5 s, GET /api/events for the "nginx access log" webhook
   (login with the key read inside the target) shows 3+ events: JSON body with source "nginx", status 200/401/404,
   and the /hook/ request's uri == "/hook/..." (token masked). grep the stored events + nginx container log for the
   random token = 0 hits.
3. Collector counters: no "cred"/"malformed" drops in its log for these. A second collector is not needed.
4. Leak scan over the run logs (+ the new nginx token) = 0.
Keep the target up. Debrief PASS/FAIL with evidence.
