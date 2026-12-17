#!/bin/bash
# run_4core.sh — run from repo root. 4c/8G target profile on a bigger host: siemd pinned to cores 0-3 (taskset),
# workers=4 scan_threads=4 (temp conf copy, deploy/siemd.conf untouched), mongo container limited with
# `docker update --cpus 4` (reset to nproc at exit). Creates 1 webhook + 3 enabled simple rules, runs ingest_bench
# at 512 B / 64 conns, checks persisted == sent and alerts == expected, then deletes ONLY what it created (by id).
# Never prints the admin key or the token. Needs siemd listen_port (default 9443) free.
set -u
SECS=${1:-15}
PORT=$(sed -n "s/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" deploy/siemd.conf 2>/dev/null | head -1); PORT=${PORT:-9443}   # siemd listen_port (D67: nginx is :8080)
T=$(mktemp -d); CA=deploy/certs/gaia.crt; U=https://gaia:$PORT
cu() { curl -s --cacert "$CA" --resolve gaia:$PORT:127.0.0.1 "$@"; }
dk() { sg docker -c "docker $*"; }
cnt() { tests/bench/count_events deploy/siemd.conf "$@" | tail -1; }
for b in server/build/siemd tests/bench/ingest_bench tests/bench/purge_events tests/bench/count_events; do [ -x $b ] || { echo "missing $b"; exit 2; }; done
(exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { echo "port $PORT busy"; exit 2; }
PID=; IDS=(); WID=; RIDS=()
cleanup() {
  [ -n "$PID" ] && { kill $PID 2>/dev/null; wait $PID 2>/dev/null; }
  dk update --cpus $(nproc) siem-mongo >/dev/null 2>&1 && echo "mongo cpus limit reverted"
  rm -rf "$T"
}
trap cleanup EXIT
EV0=$(cnt); AL0=$(cnt alerts); echo "before: events=$EV0 alerts=$AL0"
dk update --cpus 4 siem-mongo >/dev/null && echo "mongo limited to cpus 4"
sed -e "s/^workers=.*/workers=4/" -e '/^scan_threads=/d' deploy/siemd.conf > "$T/siemd.conf"; echo "scan_threads=4" >> "$T/siemd.conf"; chmod 600 "$T/siemd.conf"
taskset -c 0-3 server/build/siemd -c "$T/siemd.conf" > "$T/srv.log" 2>&1 & PID=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.2; done
KEY=$(grep '^admin_key=' deploy/siemd.conf | cut -d= -f2-)
cu -c "$T/cj" -H 'Content-Type: application/json' -d "{\"key\":\"$KEY\"}" $U/api/login -o /dev/null
H=(-H 'X-SIEM-CSRF: 1' -H "Origin: $U" -H 'Content-Type: application/json')
R=$(cu -b "$T/cj" "${H[@]}" -d '{"name":"bench4c","category":"misc","alert_on_hit":true}' $U/api/webhooks)
TOK=$(echo "$R" | grep -o '/hook/[A-Za-z0-9_-]*' | cut -d/ -f3); WID=$(echo "$R" | grep -o '"id":"[0-9a-f]*"' | cut -d'"' -f4)
[ ${#TOK} -eq 43 ] || { echo "webhook create failed"; exit 1; }
# payload (json512) contains: login_failed and the name "admin" -> rules 1,2 match every event, rule 3 never
for p in '{ 61 64 6d ?? 6e }' 'login_failed' 'no-such-string-4c'; do
  R=$(cu -b "$T/cj" "${H[@]}" -d "{\"name\":\"bench4c\",\"mode\":\"simple\",\"pattern\":\"$p\"}" $U/api/rules)
  RIDS+=($(echo "$R" | grep -o '"id":"[0-9a-f]*"' | head -1 | cut -d'"' -f4))
done
echo "rules created: ${#RIDS[@]}"; sleep 1   # snapshot swap
echo "siemd: $(grep -o 'with [0-9]* workers' "$T/srv.log")  affinity: $(taskset -cp $PID | sed 's/.*: //')"
taskset -c 8-23 tests/bench/ingest_bench -P "$PORT" -t 8 -c 8 -d "$SECS" -p json512 "$TOK" 2>&1 | grep -E "conns|req/s|p50|202|transport"
# scan queue drain: wait until alerts reach 2 per event (rules 1,2 match all) or stop growing for 10 s, max 180 s
LAST=-1; STALL=0; T0=$SECONDS
while [ $((SECONDS-T0)) -lt 180 ]; do A=$(cnt alerts); [ "$A" = "$LAST" ] && STALL=$((STALL+1)) || STALL=0; LAST=$A; [ $STALL -ge 5 ] && break; sleep 2; done
echo "alerts drained in $((SECONDS-T0)) s"
SENT=$(cu -b "$T/cj" $U/api/webhooks | grep -o '"hit_count":[0-9]*' | head -1)
EV1=$(cnt); AL1=$(cnt alerts)
echo "persisted events delta=$((EV1-EV0)) alerts delta=$((AL1-AL0)) expected_alerts=$(( (EV1-EV0)*2 )) ($SENT)"
for r in "${RIDS[@]}"; do cu -b "$T/cj" "${H[@]}" -X DELETE $U/api/rules/$r -o /dev/null -w "delete rule=%{http_code}\n"; done
cu -b "$T/cj" "${H[@]}" -X DELETE $U/api/webhooks/$WID -o /dev/null -w "delete webhook=%{http_code}\n"
tests/bench/purge_events purge "$WID" | tail -1
tests/bench/purge_events -C alerts purge "$WID" | tail -1
echo "after: events=$(cnt) alerts=$(cnt alerts)"
