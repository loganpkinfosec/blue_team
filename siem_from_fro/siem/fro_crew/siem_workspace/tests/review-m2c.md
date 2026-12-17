# M2-C security review of M1 server code (crew-3, read-only review)
Scope: server/src/http.c, tls.c, router.c, net.c, config.c (+ main.c wiring). Line numbers as of 2026-11-26.
Overall: parser and static-file handling are solid (no smuggling, traversal, or overflow found). Findings are
mostly resource-exhaustion and operational hardening.

## Medium
**M1. net.c:200 / 23-24 — connection and memory exhaustion, no per-IP limit.**
Scenario: one host opens 4096×workers idle TLS sockets (each held up to CONN_TIMEOUT_MS=10 s, then reopened). Further
accepts are `close()`d (line 200), locking out legitimate clients. Memory: each conn may buffer up to `max_body`
(config allows up to 64 MB) in `rb` plus an SSL object, so 4096 conns × workers × max_body is unbounded in practice.
Fix: per-source-IP connection cap (small hash table per worker); shorter handshake/first-byte deadline (3-5 s) than the
10 s request deadline; cap total body bytes buffered per worker; keep default max_body=1 MiB and lower the config upper bound.

**M2. net.c:195-198 — EMFILE stalls the listener (edge-triggered).**
Scenario: fd table is full (RLIMIT_NOFILE) → `accept4` fails with EMFILE, loop returns; the listener fd is EPOLLET
(line 296) so the still-queued connections never raise another event after fds free up → listener appears dead until a
*new* connection arrives. Fix: on EMFILE/ENFILE use the reserve-fd trick (accept+close a spare fd), or make the listener
level-triggered; raise RLIMIT_NOFILE at start-up (>= workers×MAX_CONNS×2 + headroom) and size MAX_CONNS_PER_WORKER from it.

**M3. net.c:146-188 — no fairness bound in conn_drive (single-connection worker monopolisation).**
Scenario: one client pipelines small requests (or streams a body faster than we parse); `for(;;)` only exits on EAGAIN/close,
so the worker serves that socket forever and other 4095 conns on that worker (and their timeouts, line 246) starve.
Fix: cap iterations per drive call (e.g. 16 requests / 256 KB), then re-arm by pushing the conn onto a ready list
processed after the epoll batch.

**M4. net.c:263 / 262 — SO_REUSEPORT lets any same-UID process share/steal the port.**
Scenario: a second (malicious or accidental) process of the same user binds 8443 with SO_REUSEPORT and receives a share of
connections (sees TLS only if it has the key, but can DoS or serve a different cert; also a second siemd silently starts and
splits traffic instead of failing with EADDRINUSE). Fix: create all listeners in the main thread before spawning workers and
detect pre-existing listeners (bind first without REUSEPORT, then dup()/per-worker accept on a shared fd with EPOLLEXCLUSIVE),
or keep REUSEPORT but check /proc/net or use a lock file.

## Low
**L1. http.c:109-113 — header scan is re-run from byte 0 on every read.** `memmem` over up to 16 KiB per incoming chunk
(net.c:170-174 calls http_parse on each read). Byte-at-a-time slowloris costs ~16 KiB scan per byte per connection (bounded
by 16 KiB header cap and 10 s timeout, so low). Fix: remember scan offset in the conn (search from `max(0,len-3)`).

**L2. net.c:23,142,186 — 10 s whole-request and response clocks.** A legitimately slow client or a large (≤8 MB static)
response over a slow link is cut at 10 s (`touch()` at net.c:142 sets the write deadline once; progress does not extend it).
Not a security bug; availability for slow uploaders. Consider extending the write deadline on progress.

**L3. tls.c:62 — SSL_ERROR_SYSCALL uses possibly stale `errno`.** If errno happens to be EAGAIN/EINTR at that point
the caller treats it as "retry" (tls.c:62 returns -EAGAIN) and the conn idles until the 10 s sweep instead of closing.
Fix: map SYSCALL errors to -ECONNRESET unless `ret==-1 && errno` was freshly set by that call (clear errno before SSL_*).

**L4. tls.c:21-44 — TLS posture is otherwise good, minor gaps.** TLS1.2+, AEAD-only suites, X25519/P-256, no compression,
no renegotiation, no tickets. Missing: `SSL_CTX_set_session_cache_mode(SSL_SESS_CACHE_OFF)` (default internal cache holds
20 k sessions/worker-ctx: memory + no forward-secrecy benefit with tickets off), `SSL_OP_PRIORITIZE_CHACHA`, handshake rate
limiting (ECDHE CPU DoS is inherent; mitigate with M1 per-IP caps). Key check (tls.c:23-24) uses `stat` on the path, not on
the opened fd, and does not verify the key is owned by the running user. Cert file is not checked for expiry (warn at start-up).

**L5. main.c / config.c — secrets in core dumps.** admin_key, mongo_pass and the TLS private key sit in process memory for the
process lifetime (`config_wipe` only at exit, main.c:101). No `prctl(PR_SET_DUMPABLE,0)` / `RLIMIT_CORE=0`, so a crash writes
them to a core file. Fix: set both at start of main(); also wipe the admin_key copy after `auth_init` copies it
(auth_init keeps its own copy) and scrub g_cfg fields no longer needed.

**L6. config.c:115-123 — permission check is mode-only.** Correctly done on the open fd with O_NOFOLLOW (no TOCTOU) and
rejects any group/other bit, which is good. Not checked: file owner == euid, and the *parent directory* being writable by
others (rename-swap attack). `base_url` (config.c:60) is not validated (scheme `https://`, no trailing slash, no path) yet
auth.c compares the Origin header with it and api.c builds webhook URLs from it: a trailing slash would silently break all
Origin-checked POSTs. Fix: validate at load time.

**L7. router.c:60-96 — static file read is synchronous in the worker.** Up to 8 MB (`STATIC_MAX_FILE`) read per request,
fully buffered; with `Cache-Control: no-store` on every static asset (http.c SEC_HEADERS) every page load re-reads the files.
Not exploitable but a cheap amplification: N requests × 8 MB memory per worker before the response is flushed. Fix: lower the
cap to 1 MB (web/ is ~40 KB), cache small assets in memory at start-up, send ETag/`Cache-Control: no-cache` for static.

**L8. router.c:117-119 — handler failure leaves partial `extra` headers.** On handler rc<0 the body is reset but
`resp->extra` (e.g. a half-set Set-Cookie) is kept and sent with the 500. Fix: `buf_reset(&resp->extra); resp->nextra=0`.

**L9. net.c:38-39 / siem_log — log injection hygiene.** siem_log prints format args verbatim; any caller that logs
attacker-controlled strings (token, path, Host) without escaping can forge log lines (newlines are rejected in header
values by the parser, but %-decoded path bytes < 0x20 are also rejected, so M1 callers are safe). Keep this invariant in M2
(api.c / alert_on_hit_stub must not log raw `raw` bodies).

## Checked, no issue found
- Request smuggling/desync: duplicate Content-Length rejected, any Transfer-Encoding rejected (TE+CL → 400), obs-fold,
  space-before-colon, bare CR/LF, NUL/controls all rejected (http.c:119-124,163-199); HTTP/1.0 keep-alive handled; consumed
  bytes tracked exactly so pipelined requests cannot desync (net.c:136-141).
- Integer overflow: Content-Length ≤10 digits into uint64 then compared to max_body (http.c:178-186); `head_len+cl`
  overflow guarded (http.c:216); net.c read sizing uses `lim - rb.len` with lim ≥ rb.len invariant.
- Path traversal: single percent-decode, rejects `%2f`, `%5c`, NUL, controls, `..` segments, dotfiles, trailing slash;
  then realpath + prefix-with-slash containment + O_NOFOLLOW + S_ISREG (router.c:62-80). Sibling-prefix dirs (`web2`) rejected.
- UAF / fd leaks: dead conns are deferred to `reap()` after the epoll batch and events check `ST_DEAD` (net.c:104-106,242);
  every error path in accept_loop frees SSL/fd/conn; SSL_set_fd does not own the fd and conn_close closes it exactly once.
- Auth fail-closed: weak `auth_check` missing → 401 on every ROUTE_AUTH route (router.c:116).
- Response splitting: resp_header validates names/values (http.c resp_header); resp_error JSON-escapes.
