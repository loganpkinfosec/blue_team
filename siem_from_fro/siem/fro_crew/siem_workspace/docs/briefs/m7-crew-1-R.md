# M7-R — Security review of the WebSocket server (crew-1, READ-ONLY)
Your client (tests/ws_client.c) is done, so independence is no longer at stake: now review crew-2's server side.
Scope: server/src/ws.c, server/include/ws.h, the upgrade hand-off + ws_step/idle/shutdown paths in server/src/net.c, the
Upgrade/Sec-WebSocket-* parsing in server/src/http.c, and hook_resolve/hook_ingest in server/src/hook.c. Contract: PLAN.md D41–D46.
Look for: memory safety (bounds, integer overflow on lengths, the read-buffer `need` growth, memmove after partial frames),
DoS (slowloris on handshake/fragments, unbounded buffers, ping floods vs DRIVE_MAX, idle timer correctness), state bugs (close
handshake, message after close, epoch/HOOK_GONE → 1008 race), token leakage in logs (>6 chars), POST/WS 404 oracle differences.
Already known and being fixed by crew-2 in M7-T (do not re-report): close-code range validation, non-minimal length encodings.
Do NOT edit any file. crew-2 is editing ws.c/hook.c in parallel; review the current tree.
Debrief: findings ranked by severity, each with file:line, a concrete failure scenario, and a suggested minimal fix; then
skipped/risk lines. If nothing serious, say so plainly.
