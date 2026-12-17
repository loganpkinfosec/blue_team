# M7-C — lingering close so 1009 survives the nginx hop (crew-1)
Your M7-V finding. For THIS task you own server/src/net.c and server/src/ws.c (+ tests/ws_test.c). crew-2 is editing api.c/rules.c
right now; do not touch those. Do NOT restart siemd/siem-collector (user-started; Fro asks before deploying).
Fix (smallest correct): when the collector closes a WS connection after sending a close frame (any code, incl. 1009/1002/1007),
flush the close frame, shutdown(SHUT_WR), then keep reading and DISCARDING input until EOF or a cap (e.g. 2 s or 2×max_body bytes,
whichever first), then close. Inside the existing epoll loop (no sleep, no thread); the connection keeps its per-IP slot until fully
closed; discarded bytes never buffer. Same behavior is fine for the HTTP error path if it shares the code, but do not widen scope.
Verify: make clean build, make test ALL PASSED, verify-hardening PASS. Live: start a SECOND collector from the new build on a spare
loopback port (e.g. 127.0.0.1:19444, same conf with port override if supported; else say how you tested) and show --abuse 11/11
direct; the via-nginx rerun happens after Fro deploys. Stop your test instance afterwards.
Debrief: short + skipped/risk lines.
