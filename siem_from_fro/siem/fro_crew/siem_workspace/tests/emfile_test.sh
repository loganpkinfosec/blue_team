#!/usr/bin/env bash
# EMFILE resilience: with RLIMIT_NOFILE=$LIM, open >128 connections, close them, and check the
# listener still answers /healthz within 2 s. Run from anywhere: tests/emfile_test.sh
set -u
cd "$(dirname "$0")/.." || exit 2
LIM=${EMFILE_LIMIT:-48}   # at 128 the server never got past ~64 accepted conns here, so EMFILE was not reached
CONF=deploy/siemd.conf
PORT=$(sed -n "s/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" "$CONF" 2>/dev/null | head -1); PORT=${PORT:-9443}   # siemd itself, not nginx (D67: nginx is :8080)
URL=https://127.0.0.1:$PORT/healthz
PID=""; FDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null; rm -f "$LOG"; }
PIDS=(); LOG=$(mktemp); trap cleanup EXIT
command -v prlimit >/dev/null || { echo "SKIP: prlimit missing"; exit 2; }
[ -x server/build/siemd ] || { echo "server/build/siemd missing"; exit 2; }
for _ in $(seq 240); do ss -ltn | grep -q ":$PORT " || break; sleep 5; done   # wait up to 20 min
ss -ltn | grep -q ":$PORT " && { echo "FAIL: port $PORT stayed busy"; exit 2; }
server/build/siemd -c "$CONF" >"$LOG" 2>&1 & PID=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.2; done
prlimit --pid "$PID" --nofile=$LIM:$LIM || { echo "FAIL: prlimit"; exit 2; }
# 250 idle TCP connections spread over 127.0.0.1-5 (the per-IP cap would stop one address at 64)
for i in $(seq 250); do exec {fd}<>/dev/tcp/127.0.0.$((i % 5 + 1))/$PORT 2>/dev/null && FDS+=("$fd"); done
echo "opened ${#FDS[@]} connections"; sleep 1
for fd in "${FDS[@]}"; do exec {fd}>&- ; done
start=$(date +%s.%N); code=000
for _ in $(seq 20); do
  code=$(curl -sk -m 2 -o /dev/null -w '%{http_code}' "$URL"); [ "$code" = 200 ] && break; sleep 0.1; done
grep -ci "emfile\|too many open" "$LOG" | sed "s/^/server log EMFILE lines: /"
el=$(echo "$(date +%s.%N) $start" | awk '{printf "%.2f",$1-$2}')
kill -0 "$PID" 2>/dev/null || { echo "FAIL: server died"; tail -3 "$LOG"; exit 1; }
EM=$(grep -ci "draining" "$LOG"); [ "$EM" -gt 0 ] || { echo "FAIL: EMFILE path was never exercised (0 draining log lines)"; exit 1; }
if [ "$code" = 200 ] && awk -v e="$el" 'BEGIN{exit !(e<=2.0)}'; then echo "PASS: /healthz 200 ${el}s after close"
else echo "FAIL: /healthz=$code after ${el}s"; tail -3 "$LOG"; exit 1; fi
