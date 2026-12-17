#!/bin/bash
# run_matrix.sh [workers] — run from repo root. Starts its own siemd on listen_port (default 9443) (must be free), logs in, creates a
# webhook, runs 1/8/64 connections for 15 s (json512), deletes the webhook and purges the bench events.
# Never prints the admin key or the token.
set -u
W=${1:-0}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PORT=$(sed -n "s/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" deploy/siemd.conf 2>/dev/null | head -1); PORT=${PORT:-9443}   # siemd listen_port (D67: nginx is :8080)
CA=deploy/certs/gaia.crt; U=https://gaia:$PORT
cu() { curl -s --cacert "$CA" --resolve gaia:$PORT:127.0.0.1 "$@"; }
for b in server/build/siemd tests/bench/ingest_bench tests/bench/purge_events; do [ -x $b ] || { echo "missing $b (make -C server; make -C tests/bench)"; exit 2; }; done
(exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && { echo "port $PORT busy"; exit 2; }
sed "s/^workers=.*/workers=$W/" deploy/siemd.conf > "$T/siemd.conf"; chmod 600 "$T/siemd.conf"
server/build/siemd -c "$T/siemd.conf" > "$T/srv.log" 2>&1 & PID=$!
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null; rm -rf "$T"' EXIT
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.2; done
KEY=$(grep '^admin_key=' deploy/siemd.conf | cut -d= -f2-)
cu -c "$T/cj" -H 'Content-Type: application/json' -d "{\"key\":\"$KEY\"}" $U/api/login -o /dev/null
H=(-H 'X-SIEM-CSRF: 1' -H "Origin: $U" -H 'Content-Type: application/json')
R=$(cu -b "$T/cj" "${H[@]}" -d '{"name":"bench","category":"misc"}' $U/api/webhooks)
TOK=$(echo "$R" | grep -o '/hook/[A-Za-z0-9_-]*' | cut -d/ -f3); ID=$(echo "$R" | grep -o '"id":"[0-9a-f]*"' | cut -d'"' -f4)
[ ${#TOK} -eq 43 ] || { echo "webhook create failed"; exit 1; }
echo "workers=$W: $(grep -o 'with [0-9]* workers' "$T/srv.log")"
for cfg in "1 1" "8 1" "8 8"; do set -- $cfg
  echo -n "conns=$(($1*$2)): "; tests/bench/ingest_bench -P "$PORT" -t $1 -c $2 -d 15 -p json512 "$TOK" 2>&1 | grep req/s
done
sleep 2
echo "hit_count: $(cu -b "$T/cj" $U/api/webhooks | grep -o '"hit_count":[0-9]*' | head -1)"
cu -b "$T/cj" "${H[@]}" -X DELETE $U/api/webhooks/$ID -o /dev/null -w "delete=%{http_code}\n"
tests/bench/purge_events purge "$TOK" | tail -2
