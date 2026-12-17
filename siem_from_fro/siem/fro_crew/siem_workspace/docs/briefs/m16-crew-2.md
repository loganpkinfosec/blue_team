# M16-A crew-2 — D72 collector: nginx access log listener (unix datagram syslog → ingest)
Read docs/briefs/m16-common.md first, then PLAN.md "M16" (binding spec: D72 + config keys), then this.

Files you own: server/src/nginxlog.c, server/src/nginxlog.h (new), server/src/main.c (SIEM_COLLECTOR wiring only),
server/src/hook.c (only an internal ingest entry point, if you need one), server/Makefile, tests/nginxlog_test.c.
crew-1 is adding the config fields (cfg->nginx_log_uri/_token/_socket/_uids/_uids_n/_max_per_sec) to config.c/h in
parallel; code against those names; if they are not in config.h yet when you need to build, wait a few minutes and
re-check (do not edit config.*). crew-1 will also add one test line to server/Makefile; leave it alone if present.

Spec (PLAN D72), key points:
- Off unless cfg->nginx_log_token[0]. Bind AF_UNIX SOCK_DGRAM at nginx_log_socket (path length checked vs
  sun_path). Parent dir: create 0711 if missing (one level; refuse if it is not a dir we own). Existing path: unlink
  only if lstat says socket AND st_uid == geteuid(); else fail closed with a clear error. chmod 0666 after bind.
  SO_PASSCRED; SO_RCVBUF sized sensibly; O_NONBLOCK|O_CLOEXEC.
- recvmsg with a control buffer; no SCM_CREDENTIALS or uid not in the list → drop (count "cred"). MSG_TRUNC →
  drop (count "too_long"; cap 16 KiB).
- Parse `<PRI>` (1-3 digits, <=191) + RFC3164 timestamp (15 chars) + ' ' + "nginx: " then the JSON body; must
  start with '{'. Anything else → drop (count "malformed"). Do not parse the JSON yourself beyond what the normal
  ingest does: hand the body to the same path a POST to /hook/<token> uses, so the event doc is identical in shape
  (body/body_error, category from the webhook, alert_on_hit, D59 batching), with src_ip "unix:nginx" and no
  transport check. Unknown token → drop (count "no_webhook"), same token cache (D9b/D34 meta-gen refresh).
- Rate cap: token bucket nginx_log_max_per_sec → drop + count "rate". Bounded work per wakeup (e.g. 256 datagrams)
  so the event loop stays fair. Counters: one log line at most per 60 s when any are non-zero; never log body text or
  more than 6 token chars.
- Shutdown: close + unlink the socket we created.
- Tests (tests/nginxlog_test.c): header parser table (good, bad PRI, short ts, wrong tag, no '{', exactly-cap,
  over-cap), cred filter (send from this process with our uid allowed / not allowed), stale-path rules (socket owned
  by us → replaced; regular file → refuse; symlink → refuse), rate cap, and an end-to-end into a test-only events
  collection (events_m16t_<pid>, dropped after) if the ingest path allows a collection setter; otherwise a stub sink.
  ASan/UBSan clean.

Done: common "Done means"; debrief with test counts and how ingest is reused.
