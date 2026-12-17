#!/bin/bash
# M6-T: live check of /api/search time-range semantics (from/to inclusive, ms) in blank/simple/nosql modes,
# cursor paging both ways, histogram vs rows. Ingests 6 tagged events into a temp webhook (deleted at the end).
set -u
cd "$(dirname "$0")/../.." || exit 2
PORT=$(sed -n "s/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" deploy/siemd.conf 2>/dev/null | head -1); PORT=${PORT:-9443}   # siemd listen_port (D67: nginx is :8080)
BASE=${SIEM_BASE:-https://127.0.0.1:$PORT}
KEY=$(sed -n 's/^admin_key=//p' deploy/siemd.conf | head -1); [ -n "$KEY" ] || { echo "no admin_key"; exit 2; }
T=$(mktemp -d); ID=""
trap '[ -n "$ID" ] && curl -sk -o /dev/null -b $T/jar -H "X-SIEM-CSRF: 1" -X DELETE $BASE/api/webhooks/$ID; rm -rf $T' EXIT
pass=0; fail=0
chk() { if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1  (want $2 got $3)"; fail=$((fail+1)); fi; }
post() { curl -sk -m 10 -b $T/jar -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' -o $T/body -w '%{http_code}' --data-binary "$2" "$BASE$1"; }
code() { post /api/search "$1"; }
# search JSON extra-fields -> received_at list (all pages, following next_cursor)
times() {
  local b=$1 out="" c
  while :; do
    [ "$(code "$b")" = 200 ] || { echo "HTTP $(cat $T/body)"; return; }
    out="$out $(jq -r '[.events[].received_at|tostring]|join(" ")' $T/body)"
    c=$(jq -r '.next_cursor // empty' $T/body); [ -n "$c" ] || break
    b=$(jq -c --arg c "$c" '. + {cursor:$c}' <<<"$b")
  done
  echo $out
}

printf '{"key":"%s"}' "$KEY" | curl -sk -o /dev/null -c $T/jar -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' --data-binary @- $BASE/api/login
[ "$(post /api/webhooks '{"name":"m6t-time-range","description":"temp","category":"misc"}')" = 201 ] || { echo "webhook create failed"; exit 2; }
ID=$(jq -r .id $T/body); TOK=$(jq -r .url $T/body | sed 's#.*/hook/##')
TAG="m6t$RANDOM$RANDOM"
for i in 0 1 2 3 4 5; do
  curl -sk -o /dev/null -H 'Content-Type: application/json' -d "{\"tag\":\"$TAG\",\"i\":$i}" $BASE/hook/$TOK
  sleep 0.05   # distinct received_at ms
done
W="\"webhooks\":[\"$ID\"]"
sleep 0.3
ALL=($(times "{\"mode\":\"simple\",\"q\":\"\",\"sort\":\"asc\",$W}"))
chk "6 events ingested, distinct times" 6 "$(printf '%s\n' "${ALL[@]}" | sort -u | wc -l)"
t0=${ALL[0]} t1=${ALL[1]} t2=${ALL[2]} t3=${ALL[3]} t4=${ALL[4]} t5=${ALL[5]}
NQ=$(jq -c -n --arg t "$TAG" '{"body.tag":$t}|tostring')

for m in "\"mode\":\"simple\",\"q\":\"\"" "\"mode\":\"simple\",\"q\":\"$TAG\"" "\"mode\":\"nosql\",\"q\":$NQ"; do
  for s in asc desc; do
    for lim in 50 1; do
      base="$m,\"sort\":\"$s\",\"limit\":$lim,$W"
      want="$t1 $t2 $t3 $t4"; [ $s = desc ] && want="$t4 $t3 $t2 $t1"
      chk "[$m $s limit=$lim] from=t1 to=t4 inclusive" "$want" "$(times "{$base,\"from\":$t1,\"to\":$t4}")"
      want="$t3 $t4 $t5"; [ $s = desc ] && want="$t5 $t4 $t3"
      chk "[$m $s limit=$lim] from only" "$want" "$(times "{$base,\"from\":$t3}")"
      want="$t0 $t1 $t2"; [ $s = desc ] && want="$t2 $t1 $t0"
      chk "[$m $s limit=$lim] to only" "$want" "$(times "{$base,\"to\":$t2}")"
      chk "[$m $s limit=$lim] from=to+1 .. empty gap" "" "$(times "{$base,\"from\":$((t1+1)),\"to\":$((t2-1))}")"
    done
  done
  chk "[$m] from == to -> 400" 400 "$(code "{$m,$W,\"from\":$t2,\"to\":$t2}")"
  chk "[$m] from > to -> 400" 400 "$(code "{$m,$W,\"from\":$t3,\"to\":$t2}")"
  chk "[$m] fractional ms -> 400" 400 "$(code "{$m,$W,\"from\":$t1.5,\"to\":$t3}")"
  chk "[$m] negative from -> 400" 400 "$(code "{$m,$W,\"from\":-1,\"to\":$t3}")"
  # histogram: 3 buckets over [t0, t5]; each row's bucket = min(floor((t-from)/step), N-1); events on from and to count
  code "{$m,$W,\"categories\":[\"misc\"],\"from\":$t0,\"to\":$t5,\"histogram\":{\"buckets\":3}}" >/dev/null
  got=$(jq -c '[.total, .total_exact, .histogram.counts]' $T/body)
  want=$(jq -c --argjson f $t0 --argjson t $t5 '(.histogram.step_ms) as $s | [6, true,
        ([.events[].received_at | ((. - $f) / $s | floor) | if . > 2 then 2 else . end] | [range(3) as $i | map(select(. == $i)) | length])]' $T/body)
  chk "[$m] histogram/total agree with rows" "$want" "$got"
  chk "[$m] step_ms = ceil((to-from)/N)" "$(( (t5 - t0 + 2) / 3 ))" "$(jq .histogram.step_ms $T/body)"
  chk "[$m] histogram needs from+to -> 400" 400 "$(code "{$m,$W,\"from\":$t0,\"histogram\":{\"buckets\":3}}")"
  chk "[$m] other category scope -> 0 rows" "0" "$(code "{$m,$W,\"categories\":[\"auth\"],\"from\":$t0,\"to\":$t5}" >/dev/null; jq '.events|length' $T/body)"
done
echo "time_range: $pass passed, $fail failed"
[ $fail = 0 ]
