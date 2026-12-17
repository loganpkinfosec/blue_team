# M16-A crew-1 — D71 custom webhook token + M16 config keys + default nginx-log webhook
Read docs/briefs/m16-common.md first, then PLAN.md "M16" (binding spec), then this.

Files you own: server/src/token.c, server/include/token.h, server/src/config.c, server/src/config.h,
server/src/api.c, tests/token_test.c, tests/config_test.c, and the api/webhook tests you need (new
tests/webhook_custom_test.c is fine; add it to server/Makefile's test list ONLY as one line — crew-2 also edits
server/Makefile, so put your line in and tell me its exact text in the debrief). Do NOT touch main.c.

Order (crew-2 is coding against your config names in parallel):
1. FIRST land config.h + config.c: nginx_log_uri / nginx_log_token / nginx_log_socket / nginx_log_uids(_n) /
   nginx_log_max_per_sec exactly as PLAN.md "M16 config keys". Strict parsing as the other keys (dup, overlong,
   range). nginx_log_uri: token_from_uri + token_validate_custom; reject on failure (the line number, never the value).
   config_wipe zeroes uri + token. Keep both binaries building.
2. token.c/h: token_validate_custom(str_t, const char **why) and token_from_uri(str_t, str_t *) per PLAN. Branch-free
   where the existing code is; canonical last char set `AEIMQUYcgkosw048`; >=16 distinct chars. URI forms:
   bare token; `https://<authority>/hook/<token>`; `wss://<authority>/hook/<token>`; authority non-empty, no '/'
   in it; nothing after the token (no '/', '?', '#'). Case-sensitive scheme is fine (lowercase only).
   Test: every token_generate() output passes (run 100k), each failure class, boundary lengths, URI edge cases.
3. api.c h_webhook_create: optional "token" (must be a JSON string if present; "" = generate). Validate → 400
   {"error":"bad_token","reason":...}; insert; E11000 on token → 409 {"error":"token_taken"} (other E11000 as today);
   token_source "user"/"generated" on the doc; GET list emits token_source (absent → "generated"). meta_gen_bump as
   today. Never log more than 6 token chars.
4. Default nginx-log webhook: at siemd start (the existing startup ensure path in api.c, next to the index ensure),
   if cfg nginx_log_token is set: find webhooks {token}; if none, insert the doc from PLAN D72 (+created_at etc. the
   same as h_webhook_create makes — reuse its builder); if present, leave it. Log one line: "nginx log webhook:
   present|created (<6 chars>…)". Mongo failure → warn and continue (siemd must not die on it).
   Test it against a test-only webhooks collection via a setter (webhooks_m16t_<pid>), dropped after.

Done: common "Done means" + token/config/webhook tests green; debrief with counts and the Makefile line you added.
