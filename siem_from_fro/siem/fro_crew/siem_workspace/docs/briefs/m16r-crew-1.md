# M16-R crew-1 — review crew-2's D72 listener (READ ONLY)
Standing rules: docs/briefs/m16-common.md. Edit nothing; report findings.
Review server/src/nginxlog.c/.h, the hook.c changes (hook_resolve ws<0 internal path, static ingest(), new
hook_ingest_local) and the collector wiring in server/src/main.c, against PLAN.md M16 D72. Look for: memory safety in
the syslog header parser and recvmsg/cmsg handling (SCM_CREDENTIALS, SCM_RIGHTS fds closed, MSG_CTRUNC), uid filter
bypass, socket path races (lstat→unlink→bind TOCTOU, symlinked parent), event-loop fairness / thread safety of the
listener thread vs the worker's token cache and D59 batch, rate-bucket overflow, that the internal path cannot be
reached from HTTP (transport check still enforced for /hook/), shutdown/unlink correctness, and token logging (≤6).
Also: crew-3 notes nginx may emit invalid JSON ("status":000, raw non-UTF-8 under escape=json) — confirm ingest stores
such lines with body_error instead of dropping or crashing.
Rank HIGH/MED/LOW with file:line and a concrete failure case. Debrief = findings only.
