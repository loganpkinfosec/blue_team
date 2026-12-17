#!/usr/bin/env bash
# M12 ingest checker + bench runner (PLAN.md M12, D59). Needs the running stack and server/$BUILD/tests/ws_client.
#   tests/ingest_verify.sh verify ws|post N [C W SIZE direct|nginx]   one run, default C=8 W=32 256 B direct
#   tests/ingest_verify.sh bench                                      the WS-BENCH rows, each verified, CAP messages a row
# Every run: fresh webhook -> ws_client --pipe --log (unique seq per message) -> page the webhook's events via /api/search ->
# assert every sent seq got an answer, acked (seq,id) set == stored (seq,id) set, 0 duplicates -> delete the webhook.
# Env: SIEM_BASE (API, https://gaia:8080; D67), DIRECT_PORT (collector, 9444), COLLECTOR_PID (default deploy/run/collector.pid),
#      CAP (bench messages a row, 4500), SECS (bench measure cap, 15), BUILD (build-crew1),
#      ROWS (bench rows, comma-separated "ws|post direct|nginx C W"). Prints ObjectIds, never tokens.
set -u
cd "$(dirname "$0")/.." || exit 2
BASE=${SIEM_BASE:-https://gaia:8080}; DPORT=${DIRECT_PORT:-9444}; CAP=${CAP:-4500}; SECS=${SECS:-15}
HP=${BASE#https://}; HP=${HP%%/*}; FHOST=${HP%%:*}; FPORT=443; case $HP in *:*) FPORT=${HP##*:};; esac   # front door (nginx) host + port
WSC=server/${BUILD:-build-crew1}/tests/ws_client
KEY=$(sed -n 's/^admin_key=//p' deploy/siemd.conf | head -1)
[ -x "$WSC" ] || { echo "build it: cd server && make BUILD=${BUILD:-build-crew1} ${BUILD:-build-crew1}/tests/ws_client"; exit 2; }
[ -n "$KEY" ] && command -v jq >/dev/null || { echo "need admin_key in deploy/siemd.conf and jq"; exit 2; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
api() { curl -sk -m 30 -b "$T/jar" -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' -o "$T/body" -w '%{http_code}' "$@"; }
c=$(api -c "$T/jar" --data-binary @<(printf '{"key":"%s"}' "$KEY") "$BASE/api/login")
[ "$c" = 204 ] || { echo "login -> $c"; exit 2; }

# run_one TRANSPORT(ws|post) PATH(direct|nginx) C W SIZE CAP SECS [WARM_MS] -> RESULT line + PASS/FAIL verify line
run_one() {
  local tr=$1 path=$2 C=$3 W=$4 S=$5 cap=$6 secs=$7 warm=${8:-300} id tok t; local -a tgt watch
  t=$([ "$tr" = ws ] && echo websocket || echo post)
  c=$(api --data-binary "{\"name\":\"ingest-verify $tr\",\"description\":\"M12 harness\",\"category\":\"misc\",\"alert_on_hit\":false,\"transport\":\"$t\"}" "$BASE/api/webhooks")
  [ "$c" = 201 ] || { echo "FAIL  create webhook -> $c"; fail=1; return; }
  id=$(jq -r .id "$T/body"); tok=$(jq -r .url "$T/body"); tok=${tok##*/hook/}
  echo "== $tr $path C=$C W=$W size=$S cap=$cap  webhook $id"
  sleep 1.2   # D34: a new webhook reaches the collector within ~1 s
  if [ "$path" = direct ]; then tgt=(--connect 127.0.0.1 --port "$DPORT"); else tgt=(--port "$FPORT"); fi
  watch=(--watch "collector=${COLLECTOR_PID:-$(cat deploy/run/collector.pid)}" --watch "mongod=$(pgrep -o mongod)")
  [ "$path" = nginx ] && for p in $(pgrep -P "$(pgrep -o -x nginx)" -x nginx); do watch+=(--watch "nginx=$p"); done
  SIEM_HOOK_TOKEN=$tok "$WSC" --host "$FHOST" --cafile deploy/certs/gaia.crt "${tgt[@]}" --pipe $([ "$tr" = post ] && echo --post) \
    --conns "$C" --window "$W" --size "$S" --secs "$secs" --warm "$warm" --cap "$cap" "${watch[@]}" --log "$T/log" 2>"$T/err" | grep -E '^RESULT|^pipe:'
  sort -u "$T/err" | head -3 | sed 's/^/  stderr: /'
  # stored (seq id), every page; the seq is the 10 digits after {"ws_bench":"
  local cur=null total='' n=0
  : > "$T/stored"
  while :; do
    c=$(api --data-binary "{\"mode\":\"simple\",\"q\":\"\",\"limit\":500,\"webhooks\":[\"$id\"],\"cursor\":$cur}" "$BASE/api/search")
    [ "$c" = 200 ] || { echo "FAIL  search -> $c"; fail=1; break; }
    [ -n "$total" ] || total=$(jq -r 'if .total_exact then .total else "inexact" end' "$T/body")
    jq -r '.events[] | "\(.raw[13:23]|tonumber) \(.id)"' "$T/body" >> "$T/stored" || { echo "FAIL  event without a seq"; fail=1; break; }
    cur=$(jq -c .next_cursor "$T/body"); [ "$cur" = null ] && break
    n=$((n+1)); [ $n -lt 1000 ] || { echo "FAIL  paging did not end"; fail=1; break; }
  done
  c=$(api -X DELETE "$BASE/api/webhooks/$id"); [ "$c" = 204 ] || { echo "FAIL  delete webhook $id -> $c"; fail=1; }
  echo "   deleted webhook $id"
  local A E N sent ack st dup lost extra
  A=$(grep -c '^A ' "$T/log"); E=$(grep -c '^E ' "$T/log"); N=$(grep -c '^N ' "$T/log")
  sent=$(cut -d' ' -f2 "$T/log" | sort -n | uniq | wc -l)
  awk '$1=="A"{print $2, $3}' "$T/log" | sort > "$T/acked"; sort "$T/stored" > "$T/st"
  st=$(wc -l < "$T/st"); dup=$(cut -d' ' -f1 "$T/st" | sort | uniq -d | wc -l)
  lost=$(comm -23 "$T/acked" "$T/st" | wc -l)                    # acked but not stored (or stored under another id)
  extra=$(comm -13 "$T/acked" "$T/st" | cut -d' ' -f1 | sort > "$T/x"; awk '$1!="A"{print $2}' "$T/log" | sort | comm -23 "$T/x" - | wc -l)  # stored, never sent or acked
  local why=''
  [ "$sent" = $((A+E+N)) ] || why+=" log has repeated seqs"
  [ "$sent" -gt 0 ] && [ "$sent" -le "$cap" ] || why+=" sent=$sent outside 1..$cap"
  [ "$total" = "$st" ] || why+=" search total=$total != paged=$st"
  [ "$dup" = 0 ] || why+=" $dup duplicate seqs stored"
  [ "$lost" = 0 ] || why+=" $lost acked not stored"
  [ "$extra" = 0 ] || why+=" $extra stored but never sent/answered"
  [ "$N" = 0 ] || why+=" $N got no answer (connection ended)"
  local msg="sent=$sent acked=$A error_replies=$E no_reply=$N stored=$st dups=$dup acked_not_stored=$lost"
  if [ -z "$why" ]; then echo "PASS  acked == stored: $msg"; else echo "FAIL  $msg:$why"; fail=1; fi
  [ "$E" = 0 ] || { echo "   error replies:"; grep '^E ' "$T/log" | cut -d' ' -f3- | sort | uniq -c | head -5; }
}

case ${1:-} in
  verify) [ $# -ge 3 ] && [[ $2 =~ ^(ws|post)$ ]] && [[ $3 =~ ^[0-9]+$ ]] || { sed -n 3,4p "$0"; exit 2; }
          run_one "$2" "${7:-direct}" "${4:-8}" "${5:-32}" "${6:-256}" "$3" 600 0;;
  bench)  IFS=, read -ra rows <<< "${ROWS:-ws direct 1 1,ws direct 1 32,ws direct 32 1,ws direct 32 32,ws nginx 32 32,post direct 32 32}"
          for r in "${rows[@]}"; do
            set -- $r; run_one "$1" "$2" "$3" "$4" 256 "$CAP" "$SECS"; sleep 2; done;;
  *) sed -n 2,8p "$0"; exit 2;;
esac
[ $fail = 0 ] && echo "INGEST VERIFY: ALL PASS" || echo "INGEST VERIFY: FAILURES"
exit $fail
