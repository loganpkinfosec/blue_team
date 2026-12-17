#!/usr/bin/env bash
# Build and run the whole SIEM: siem.sh [start|stop [--all]|status]. Run from anywhere.
# Stack (M6 D30): mongo (compose) -> siemd 127.0.0.1:9443 -> siem-collector 127.0.0.1:9444 -> nginx (compose, 8080, D67).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
CONF=deploy/siemd.conf CRT=deploy/certs/gaia.crt KEY=deploy/certs/gaia.key RUN=deploy/run
COMPOSE=(compose -f deploy/docker-compose.yml --profile proxy)
conf() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | head -1; }
PORT=$(conf listen_port); PORT=${PORT:-9443}
CPORT=$(conf collector_port); CPORT=${CPORT:-9444}
FPORT=8080   # D67 front door (nginx listen 8080 ssl)
URL=https://gaia:$FPORT

die()  { echo "error: $*" >&2; exit 1; }
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# answers() port: any HTTPS response from gaia on that local port
answers() { curl -s -m 2 --cacert "$CRT" --resolve "gaia:$1:127.0.0.1" -o /dev/null "https://gaia:$1/"; }
wait_up() { for _ in $(seq 50); do answers "$1" && return 0; sleep 0.2; done; return 1; }
# live_pid name: pid of our running daemon (siemd | siem-collector), or nothing
live_pid() {
  local p; p=$(cat "$RUN/${1#siem-}.pid" 2>/dev/null || true)
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "$1" ] && echo "$p" || true
}
# docker, with the same sg fallback mongo_up.sh uses
dk() {
  if docker info >/dev/null 2>&1; then docker "$@"
  elif command -v sg >/dev/null; then local a; printf -v a '%q ' docker "$@"; sg docker -c "$a"
  else die "cannot talk to docker"; fi
}

# run_daemon name port: start server/build/<name> unless running, wait until it answers TLS on port
run_daemon() {
  local p; p=$(live_pid "$1")
  if [ -n "$p" ]; then echo "$1 already running (pid $p)"; return; fi
  ! port_busy "$2" || die "port $2 is busy (not our $1); stop whatever uses it"
  nohup setsid "server/build/$1" -c "$CONF" >>"$RUN/${1#siem-}.log" 2>&1 </dev/null &
  echo $! >"$RUN/${1#siem-}.pid"
  wait_up "$2" || die "$1 did not answer on 127.0.0.1:$2 within 10s; see $RUN/${1#siem-}.log"
  echo "$1 running (pid $(cat "$RUN/${1#siem-}.pid"), 127.0.0.1:$2)"
}

stop_daemon() {
  local p; p=$(live_pid "$1")
  if [ -z "$p" ]; then echo "$1 not running"; return; fi
  kill -TERM "$p"
  for _ in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$p" 2>/dev/null; then echo "$1 (pid $p) still alive after 10s" >&2; exit 1; fi
  rm -f "$RUN/${1#siem-}.pid"; echo "$1 stopped"
}

start() {
  local missing=() t
  for t in gcc make openssl curl docker; do command -v "$t" >/dev/null || missing+=("$t"); done
  [ ${#missing[@]} -eq 0 ] || die "missing tools: ${missing[*]}"
  scripts/setup_secrets.sh
  { [ -f "$CRT" ] && [ -f "$KEY" ]; } || scripts/gen_cert.sh
  scripts/mongo_up.sh
  make -C server >/dev/null || die "build failed (run: make -C server)"
  server/build/siemd -c "$CONF" --check || die "config check failed"
  mkdir -p "$RUN"
  run_daemon siemd "$PORT"
  run_daemon siem-collector "$CPORT"
  dk "${COMPOSE[@]}" up -d nginx >/dev/null || die "nginx failed to start; see: docker logs siem-nginx"
  wait_up "$FPORT" || die "nginx did not answer on :$FPORT within 10s; see: docker logs siem-nginx"
  echo "SIEM running"
  echo "  URL:       $URL"
  echo "  login:     the admin_key line in $CONF (not printed here)"
  echo "  cert:      $PWD/$CRT  (import into the browser, or accept the warning)"
  echo "  logs:      $PWD/$RUN/{siemd,collector}.log, docker logs siem-nginx"
  echo "  stop:      $0 stop   (add --all to also stop mongo)"
  getent hosts gaia >/dev/null || echo "  NOTE: 'gaia' does not resolve; add this line to /etc/hosts:  127.0.0.1 gaia"
}

stop() {
  # nginx is useless without siemd, so it always stops with it
  dk "${COMPOSE[@]}" stop nginx >/dev/null 2>&1 && echo "nginx stopped" || echo "nginx: stop failed (not running?)"
  stop_daemon siem-collector
  stop_daemon siemd
  if [ "${1:-}" = --all ]; then dk "${COMPOSE[@]}" stop; fi
}

status() {
  local n p
  for n in siemd siem-collector; do
    p=$(live_pid "$n"); printf '%-10s %s\n' "${n#siem-}:" "$([ -n "$p" ] && echo "running, pid $p" || echo "not running")"
  done
  p=$(dk inspect -f '{{.State.Status}}' siem-nginx 2>/dev/null) || p="not running"; printf '%-10s %s\n' nginx: "${p//$'\n'/}"
  p=$(dk inspect -f '{{.State.Health.Status}}' siem-mongo 2>/dev/null) || p="not running"; printf '%-10s %s\n' mongo: "${p//$'\n'/}"
  printf '%-10s %s\n' url: "$(answers "$FPORT" && echo "$URL answering" || echo "$URL not answering")"
}

case "${1:-start}" in
  start) start ;;
  stop) stop "${2:-}" ;;
  status) status ;;
  *) echo "usage: $0 [start|stop [--all]|status]" >&2; exit 2 ;;
esac
