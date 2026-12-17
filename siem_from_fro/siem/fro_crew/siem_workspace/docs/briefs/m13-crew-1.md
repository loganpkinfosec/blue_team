# M13 (crew-1) — email on alert: SMTP mailer in siemd + config wiring
Read PLAN.md "M13" (D60–D64; yours is D62 + config): it is the contract.

## Build
1. include/notify.h + src/notify.c: a mailer thread in siemd (NOT the collector).
   - API: int notify_start(void); void notify_stop(void); int notify_status(const http_req*, http_resp*);
     int notify_test(const http_req*, http_resp*); int notify_addr_ok(const char *s, size_t n);
     Write notify.h FIRST and tell nobody anything: crew-2 codes against exactly these prototypes (it calls
     notify_addr_ok for email_to validation and wires the two routes in api.c).
   - notify_addr_ok: one address, ≤254, ASCII local@domain, local 1..64, domain has a dot, labels [A-Za-z0-9-],
     no CR/LF/space/comma/<>/quotes/control chars. Returns 1 if ok.
   - Every notify_interval_secs: find alerts {email_state:"pending"} oldest first (limit 500, use the partial index
     crew-2 adds: {email_state:1, matched_at:1}), group by recipient (email_to or notify_default_to), send ONE
     digest per recipient, then update those _ids: email_state "sent" + email_at; on failure $inc email_attempts and
     keep "pending" until 3 attempts, then "failed" + email_err (short, no secrets). Only update the email_* fields
     (closed alerts are immutable for everything else; do not touch status/closure).
   - Global cap notify_max_per_hour (sliding hour, test emails count). Over the cap → leave pending.
   - Digest content: subject "[gaia SIEM] N new alert(s)"; plain-text body lists ≤50 lines of: time (UTC ISO),
     alert type (rule name, or "Endpoint hit — <webhook name>"), webhook name, category, alert id; "+K more" if
     needed; link https://gaia/. NEVER include the raw event payload or tokens.
2. src/smtp.c (+ a header): implicit TLS to smtp_host:smtp_port with OpenSSL (system CA store, verify the chain AND
   the hostname, TLS ≥1.2), EHLO, AUTH PLAIN (base64 user\0user\0pass), MAIL FROM, RCPT TO, DATA (CRLF, dot-stuffing,
   Date/Message-ID/From/To/Subject/MIME-Version/Content-Type: text/plain; charset=UTF-8), QUIT. Multi-line reply
   parsing, reply-code checks at each step, per-op timeouts (connect 10 s, io 30 s), bounded reply buffer. Reject
   CR/LF in any header value (header injection). Wipe the password buffer (explicit_bzero) after use.
3. Credential: smtp_secret_file (default deploy/smtp.secret), lines "user=…" and "pass=…". Refuse (configured=false,
   log once) if the mode is not 0600, it's not a regular file, or the owner isn't us. NEVER log or print its contents,
   and don't open the real file in tests: use a fake secret file + a fake SMTP server.
4. Routes: GET /api/notify/status and POST /api/notify/test with the exact JSON in PLAN.md D62 (test: ≤1 per 10 s → 429;
   not configured → 503; SMTP failure → 502 with a short detail that has no secrets).
5. config.c/h + deploy/siemd.conf + scripts/setup_secrets.sh: notify_enabled=1, smtp_host=smtp.gmail.com,
   smtp_port=465, smtp_secret_file=deploy/smtp.secret, notify_from (default = the smtp user),
   notify_default_to=loganpkinfosec@gmail.com, notify_interval_secs=60 (10..3600), notify_max_per_hour=20 (1..500),
   alert_on_hit_max_per_sec=1000 (0..1000000). setup_secrets.sh must never create or overwrite smtp.secret.
   Keep siemd.conf mode 0600.
6. main.c: siemd starts notify_start() after the db pool is up (notify problems must NOT stop siemd: log and run
   without email); stops it at shutdown. The collector calls hook_alert_config(g_cfg.alert_on_hit_max_per_sec)
   (crew-2 provides it in hook.h; prototype `int hook_alert_config(int max_per_sec);`, returns 0 or -errno).
7. Makefile: add notify.c/smtp.c to siemd (and to the collector only if needed for notify_addr_ok; crew-2 links it in
   api.c's validation, so if api.c is in both binaries, both get notify.o). Add tests/notify_test.c. crew-2 may add one
   line for its own test: keep your edits to your own lines.

## tests/notify_test.c
A fake implicit-TLS SMTP server (self-signed test CA you generate in the test dir, with smtp_host pointing at it; no
real network). Cover: the happy path (check the transcript: AUTH PLAIN, dot-stuffing, headers), a wrong cert host →
refused, bad reply codes at each step, a multi-line EHLO, timeout, header injection rejected, a secret file with mode
0644 refused, notify_addr_ok vectors, digest grouping by recipient, cap enforcement, retry→failed after 3, and
status/test JSON shapes. Run under ASan/UBSan.

## Files you own
server/src/notify.c, server/src/smtp.c, server/include/notify.h (+ smtp.h), tests/notify_test.c, server/src/config.c/h,
server/src/main.c, deploy/siemd.conf, scripts/setup_secrets.sh, the Makefile entries above.
Do NOT edit api.c, hook.*, scan.*, alerts_api.*, rules.*, web/.

## Constraints
Hardening flags as is, -Werror clean. Never read deploy/smtp.secret. No real email: do NOT connect to smtp.gmail.com
(Fro sends the one live test after deploy). Never restart the live daemons.
Done = build clean, ALL TESTS PASSED, notify_test under ASan/UBSan clean, `siemd --check` OK with the new keys,
hardening check PASS, and a debrief with the JSON shapes and any deviation from D62.
