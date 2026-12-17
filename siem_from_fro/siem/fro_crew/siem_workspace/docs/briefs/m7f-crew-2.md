# M7-F — WS memory pinning fix (crew-2), from crew-1's M7-R review finding #2 (PLAN.md M7 log)
Problem: a client can pin ~2×max_body per connection indefinitely: send a max-size fragment (kept in s->msg), start a near-max
continuation frame (kept in rb until complete, ws.c 1009 check only after the whole frame arrives), and keep alive with pings.
net.c never shrinks rb in WS mode (handle_request does for HTTP).
Fix (minimal, as suggested by the reviewer; take a smaller correct one if you see it):
- ws_step: for DATA frames pass `max - s->msg.len` as the limit to ws_frame_parse (header is enough to reject early → 1009);
  control frames keep `max` (a ping mid-message must not be 1009'd).
- net.c after ws_step: if rb is empty and its capacity > 64 KiB, free it (same as the HTTP path does).
Files: server/src/ws.c, server/src/net.c, tests/ws_test.c. Test: the fragment + oversized-continuation case is rejected 1009 as soon as
its header arrives (before the payload); a ping between fragments still works.
Done: make clean build no new warnings, make test ALL PASSED, verify-hardening PASS. Debrief short + skipped/risk lines.
