# M16-F crew-2 — fix crew-1's review findings in the nginx listener
Standing rules: docs/briefs/m16-common.md. Files: server/src/nginxlog.c/.h, server/src/hook.c/.h, tests/nginxlog_test.c.
Findings (crew-1, M16-R) and Fro's decisions:
1. MED nginxlog.c:270/hook.c:63 — Mongo hang/refusal: every line reconnects with no backoff; stop not checked in the
   256 loop. FIX: on a db failure enter backoff (e.g. 250 ms doubling to 5 s, reset on success); while backing off,
   drain+drop datagrams counted as "db" without touching Mongo; check the stop pipe per datagram; one log line per
   backoff transition, not per line. Test: stubbed failing sink → stop returns < 1 s; log lines bounded.
2. MED nginxlog.c:105 — a second collector unlinks the live socket. FIX: before unlinking a stale socket, connect()
   to it (non-blocking AF_UNIX DGRAM); success → refuse (EADDRINUSE, clear message), ECONNREFUSED → stale, unlink.
   Test both.
3. MED cap: raise the line cap to 64 KiB (escaped URLs can double). Keep the too_long counter.
4. LOW fds via SCM_RIGHTS closed on the listener thread: set SO_PASSRIGHTS=0 when the kernel supports it (ignore
   ENOPROTOOPT/EINVAL with a fallback to today's close path); keep the uid check.
5. LOW chmod follows symlinks: remove the path-based chmod race — e.g. set the socket mode via fchmod on the socket fd
   BEFORE bind (Linux honours it for AF_UNIX? verify; if not, use a temporary umask(0111) around bind() done before any
   thread starts, or O_PATH|O_NOFOLLOW + fchmodat on /proc/self/fd). Then lstat and confirm dev/ino is our socket.
   crew-3 is also switching the compose mount to :ro.
6. LOW "accepted" counted at queue time: count accepted only after the batch flush succeeds; failed flushes → "db".
7. LOW note: unix dgram queue is net.unix.max_dgram_qlen, not SO_RCVBUF — fix the comment; no sysctl changes.
Done: make all clean, make test ALL TESTS PASSED (ASan/UBSan for nginxlog_test), verify-hardening passes; debrief
with per-finding status and test counts.
