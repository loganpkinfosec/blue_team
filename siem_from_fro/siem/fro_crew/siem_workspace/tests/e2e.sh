#!/usr/bin/env bash
# End-to-end test of the running stack (nginx -> siemd + collector). Start it first: scripts/siem.sh start
set -u
cd "$(dirname "$0")/.." || exit 2
CONF=deploy/siemd.conf
BASE=${SIEM_BASE:-https://gaia:8080}
T=$(mktemp -d); trap 'cleanup' EXIT
cleanup() { rm -rf "$T"; }
prop() { sleep 1.2; }   # D34: rule/webhook changes reach the collector within ~1 s
KEY=$(sed -n 's/^admin_key=//p' "$CONF" | head -1)
MAXB=$(sed -n 's/^max_body=//p' "$CONF" | head -1); MAXB=${MAXB:-1048576}
[ -n "$KEY" ] || { echo "no admin_key in $CONF"; exit 2; }
HAVE_JQ=0; command -v jq >/dev/null && HAVE_JQ=1
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
chk() { # name expected actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "want $2 got $3"; fi; }

curl -sk -m 5 -o /dev/null "$BASE/" || { echo "$BASE not answering; run scripts/siem.sh start"; exit 2; }

# curl helpers: body -> $T/body, headers -> $T/hdr, prints status code
req() { # method path [curl args...]; logs the ObjectId (never a token) of each object it creates, on stderr
  local m=$1 p=$2 c id; shift 2
  c=$(curl -sk -m 10 -X "$m" -D "$T/hdr" -o "$T/body" -w '%{http_code}' "$@" "$BASE$p")
  if [ "$m" = POST ] && [ "$c" = 201 ]; then case $p in /api/webhooks|/api/rules|/api/queries)
    id=$(grep -o '"id"[[:space:]]*:[[:space:]]*"[0-9a-f]\{24\}"' "$T/body" | head -1 | grep -o '[0-9a-f]\{24\}')
    echo "ID    created ${p#/api/} ${id:-?}" >&2; [ -n "$id" ] && echo "$id" >> "$T/made_${p#/api/}";; esac; fi
  printf '%s' "$c"; }
CSRF=(-H 'X-SIEM-CSRF: 1')
CK=(-b "$T/jar")
json_get() { # field from $T/body (string/number)
  if [ $HAVE_JQ = 1 ]; then jq -r ".$1 // empty" "$T/body"
  else sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' "$T/body" | head -1; fi; }

# --- auth ---
c=$(req POST /api/login "${CSRF[@]}" -H 'Content-Type: application/json' -d '{"key":"wrong-wrong-wrong-wrong-wrong-wrong-xx"}')
chk "login bad key -> 401" 401 "$c"
c=$(req POST /api/login "${CSRF[@]}" -H 'Content-Type: application/json' -c "$T/jar" --data-binary @<(printf '{"key":"%s"}' "$KEY"))
chk "login good key -> 204" 204 "$c"
sc=$(grep -i '^set-cookie:' "$T/hdr" | tr -d '\r')
fl=1; for f in HttpOnly Secure 'SameSite=Strict'; do echo "$sc" | grep -qi "$f" || fl=0; done
[ $fl = 1 ] && ok "cookie flags HttpOnly/Secure/SameSite=Strict" || bad "cookie flags" "got: ${sc%%=*}"
chk "GET /api/webhooks no cookie -> 401" 401 "$(req GET /api/webhooks)"
chk "GET /api/events no cookie -> 401" 401 "$(req GET /api/events)"
c=$(req POST /api/webhooks "${CK[@]}" -H 'Content-Type: application/json' -d '{"name":"x","description":"","category":"misc"}')
case $c in 401|403) ok "POST w/o CSRF header -> $c";; *) bad "POST w/o CSRF header" "got $c";; esac

# --- create ---
mk() { req POST /api/webhooks "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary "$1"; }
c=$(mk '{"name":"e2e hook","description":"d","category":"network","alert_on_hit":false}')
chk "create webhook -> 201" 201 "$c"
ID=$(json_get id); TOK=$(json_get token); URL=$(json_get url)
[ ${#TOK} -eq 43 ] && ok "token is 43 chars" || bad "token length" "${#TOK}"
case $URL in *"/hook/$TOK") ok "url ends in /hook/<token>";; *) bad "url shape" "$URL";; esac
chk "invalid category -> 400" 400 "$(mk '{"name":"a","description":"","category":"bogus"}')"
LONG=$(head -c 129 /dev/zero | tr '\0' a)
chk "name too long -> 400" 400 "$(mk "{\"name\":\"$LONG\",\"description\":\"\",\"category\":\"misc\"}")"
chk "unknown field -> 400" 400 "$(mk '{"name":"a","description":"","category":"misc","evil":1}')"
c=$(req GET /api/webhooks "${CK[@]}"); chk "list webhooks -> 200" 200 "$c"
grep -q "$ID" "$T/body" && ok "list contains new webhook" || bad "list contains webhook" "id not found"
[ "$(head -c1 "$T/body")" = "[" ] && ok "list is bare array" || bad "list is bare array" "$(head -c20 "$T/body")"

# --- ingest ---
chk "POST JSON to hook -> 202" 202 "$(req POST /hook/$TOK -H 'Content-Type: application/json' -d '{"a":1,"msg":"hello"}')"
sleep 0.2
chk "POST text to hook -> 202" 202 "$(req POST /hook/$TOK -H 'Content-Type: text/plain' -d 'plain text line')"
c1=$(req POST /hook/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA -d x); cp "$T/body" "$T/b1"
c2=$(req POST '/hook/bad!token' -d x); cp "$T/body" "$T/b2"
chk "unknown token -> 404" 404 "$c1"; chk "malformed token -> 404" 404 "$c2"
# --- D45 per-webhook transport: default post/https, websocket/wss, mismatch = the same 404 as an unknown token ---
case $URL in https://*) ok "default transport url is https://";; *) bad "default transport url" "$URL";; esac
chk "transport bogus -> 400" 400 "$(mk '{"name":"t","description":"","category":"misc","alert_on_hit":false,"transport":"ftp"}')"
chk "create websocket webhook -> 201" 201 "$(mk '{"name":"e2e ws","description":"","category":"misc","alert_on_hit":false,"transport":"websocket"}')"
WID=$(json_get id); WTOK=$(json_get token)
case $(json_get url) in "wss://"*"/hook/$WTOK") ok "websocket url is wss://.../hook/<token>";; *) bad "websocket url" "$(json_get url)";; esac
prop
UPG=(-H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
chk "POST on websocket hook -> 404" 404 "$(req POST /hook/$WTOK -d x)"
cmp -s "$T/body" "$T/b1" && ok "ws-hook POST 404 body = unknown-token body" || bad "ws-hook POST 404 body" "differs from unknown token"
chk "Upgrade on post hook -> 404" 404 "$(req GET /hook/$TOK "${UPG[@]}")"
cmp -s "$T/body" "$T/b1" && ok "post-hook Upgrade 404 body = unknown-token body" || bad "post-hook Upgrade 404 body" "differs from unknown token"
chk "delete websocket webhook -> 204" 204 "$(req DELETE /api/webhooks/$WID "${CK[@]}" "${CSRF[@]}")"
cmp -s "$T/b1" "$T/b2" && ok "404 bodies identical" || bad "404 bodies identical" "differ"
head -c $((MAXB+1024)) /dev/zero | tr '\0' a > "$T/big"
chk "body > max_body -> 413" 413 "$(req POST /hook/$TOK --data-binary @"$T/big")"

# --- events ---
c=$(req GET "/api/events?webhook=$ID" "${CK[@]}"); chk "list events -> 200" 200 "$c"
EV=$(tr -d '\n' < "$T/body")
case $EV in '{"events":['*) ok "events wrapped in {events:[..]}";; *) bad "events shape" "${EV:0:30}";; esac
n=$(grep -o '"raw"' "$T/body" | wc -l); chk "two events returned" 2 "$n"
p1=$(echo "$EV" | grep -bo 'plain text line' | head -1 | cut -d: -f1)
p2=$(echo "$EV" | grep -bo 'hello' | head -1 | cut -d: -f1)
[ -n "$p1" ] && [ -n "$p2" ] && [ "$p1" -lt "$p2" ] && ok "newest first" || bad "newest first" "p1=$p1 p2=$p2"
echo "$EV" | grep -q 'plain text line' && echo "$EV" | grep -q '\\"msg\\":\\"hello\\"\|"msg":"hello"' && ok "raw content correct" || bad "raw content" "missing"
for _try in 1 2 3 4 5 6 7 8 9 10; do   # counters flush within ~1 s (D13)
req GET /api/webhooks "${CK[@]}" >/dev/null
if [ $HAVE_JQ = 1 ]; then hc=$(jq -r --arg id "$ID" '.[]|select(.id==$id)|.hit_count' "$T/body")
else hc=$(tr -d '\n' < "$T/body" | grep -o "{[^{}]*\"id\":\"$ID\"[^{}]*}" | sed -n 's/.*"hit_count":\([0-9]*\).*/\1/p'); fi
[ "$hc" = 2 ] && break; sleep 0.25; done
chk "hit_count = 2" 2 "$hc"

# --- delete ---
chk "delete -> 204" 204 "$(req DELETE /api/webhooks/$ID "${CK[@]}" "${CSRF[@]}")"; prop
chk "hook after delete -> 404" 404 "$(req POST /hook/$TOK -d x)"
req GET /api/webhooks "${CK[@]}" >/dev/null
grep -q "$ID" "$T/body" && bad "deleted hook absent from list" "still listed" || ok "deleted hook absent from list"

# --- token cache invalidation across workers (D9b) ---
c=$(mk '{"name":"e2e cache","description":"","category":"misc","alert_on_hit":false}')
chk "create cache-test webhook -> 201" 201 "$c"
ID2=$(json_get id); TOK2=$(json_get token)
N=48; ok202=0
for i in $(seq $N); do c=$(curl -sk -m 10 -o /dev/null -w '%{http_code}' -H 'Connection: close' -X POST -d "warm$i" "$BASE/hook/$TOK2"); [ "$c" = 202 ] && ok202=$((ok202+1)); done
chk "$N warm-up POSTs on separate connections all 202" "$N" "$ok202"
n=0; for _try in 1 2 3 4 5 6 7 8 9 10; do   # events are written asynchronously? poll up to 2.5 s
  req GET "/api/events?webhook=$ID2&limit=500" "${CK[@]}" >/dev/null; n=$(grep -o '"raw"' "$T/body" | wc -l)
  [ "$n" = "$ok202" ] && break; sleep 0.25; done
chk "events count == number of 202s ($ok202)" "$ok202" "$n"
chk "delete cache-test webhook -> 204" 204 "$(req DELETE /api/webhooks/$ID2 "${CK[@]}" "${CSRF[@]}")"; prop
n404=0; for i in $(seq $N); do c=$(curl -sk -m 10 -o /dev/null -w '%{http_code}' -H 'Connection: close' -X POST -d "stale$i" "$BASE/hook/$TOK2"); [ "$c" = 404 ] && n404=$((n404+1)); done
chk "$N POSTs after delete (new connections) all 404, no stale cache hit" "$N" "$n404"

# --- headers (on a static page) ---
req GET / >/dev/null
for h in strict-transport-security content-security-policy x-content-type-options; do
  grep -qi "^$h:" "$T/hdr" && ok "header $h present" || bad "header $h" "missing"; done
grep -qi '^x-content-type-options: *nosniff' "$T/hdr" && ok "nosniff value" || bad "nosniff value" "wrong"

# --- second instance on the same port ---
if [ -x server/build/siemd ]; then
  timeout 10 server/build/siemd -c "$CONF" >"$T/second.log" 2>&1; rc=$?
  if [ $rc -ne 0 ] && [ $rc -ne 124 ]; then ok "second siemd on same port exits nonzero (rc=$rc)"; else bad "second siemd on same port" "rc=$rc"; fi
fi

# --- M3: rules, alerts, search (skipped until the /api/rules routes exist) ---
m3() {
  local c a AID BID ATOK BTOK R1 R2 N="e2e-$$" i seen
  c=$(req GET /api/rules "${CK[@]}")
  if [ "$c" = 404 ]; then echo "SKIP  M3 rules/alerts/search ( /api/rules -> 404 )"; return; fi
  chk "list rules -> 200" 200 "$c"
  c=$(mk "{\"name\":\"$N-a\",\"description\":\"\",\"category\":\"misc\",\"alert_on_hit\":true}"); AID=$(json_get id); ATOK=$(json_get token)
  c=$(mk "{\"name\":\"$N-b\",\"description\":\"\",\"category\":\"misc\",\"alert_on_hit\":false}"); BID=$(json_get id); BTOK=$(json_get token)
  rule() { req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary "$1"; }
  chk "create simple hex rule -> 201" 201 "$(rule "{\"name\":\"$N-hex\",\"sources\":[\"$AID\",\"$BID\"],\"mode\":\"simple\",\"pattern\":\"{ 41 41 ?? 11 42 }\"}")"; R1=$(json_get id)
  chk "create simple text rule -> 201" 201 "$(rule "{\"name\":\"$N-cmd\",\"sources\":[\"$AID\",\"$BID\"],\"mode\":\"simple\",\"pattern\":\"cmd.exe\"}")"; R2=$(json_get id)
  chk "bad hex rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"sources\":[\"$AID\",\"$BID\"],\"mode\":\"simple\",\"pattern\":\"{ 41 zz }\"}")"
  chk "nosql \$where rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"sources\":[\"$AID\",\"$BID\"],\"mode\":\"nosql\",\"pattern\":\"{\\\"\$where\\\":\\\"1\\\"}\"}")"
  prop; printf 'AA\000\021B' > "$T/p_hex"
  post() { req POST /hook/$1 -H 'Content-Type: application/octet-stream' --data-binary "$2"; }
  chk "ingest hex payload -> 202" 202 "$(post "$ATOK" @"$T/p_hex")"
  chk "ingest cmd.exe payload -> 202" 202 "$(post "$ATOK" 'run cmd.exe now')"
  chk "ingest cmd+powershell payload -> 202" 202 "$(post "$ATOK" 'cmd.exe then powershell')"
  chk "ingest foo payload -> 202" 202 "$(post "$ATOK" 'foo bar')"
  chk "ingest cmd.exe on non-alerting hook -> 202" 202 "$(post "$BTOK" 'cmd.exe on b')"
  chk "ingest JSON user=root -> 202" 202 "$(req POST /hook/$ATOK -H 'Content-Type: application/json' -d '{"user":"root"}')"
  alerts() { req GET "/api/alerts?limit=200${1:-}" "${CK[@]}" >/dev/null; tr -d '\n' < "$T/body"; }
  seen=0
  for i in 1 2 3 4 5 6; do
    a=$(alerts)
    case $a in *"$N-hex"*"$N-cmd"*|*"$N-cmd"*"$N-hex"*) seen=1; break;; esac; sleep 0.5
  done
  [ $seen = 1 ] && ok "both rules alert within 3 s" || bad "alerts for both rules" "${a:0:300}"
  seen=0; for i in 1 2 3 4 5 6; do a=$(alerts); case $a in *"$BID"*) seen=1; break;; esac; sleep 0.5; done   # D61: rule matches always alert
  [ $seen = 1 ] && ok "D61 rule alert on alert_on_hit=false hook in default alerts" || bad "D61 rule alert on alert_on_hit=false hook" "not in default list"
  seen=0; for i in 1 2 3 4 5 6; do a=$(alerts '&all=1'); case $a in *"$BID"*) seen=1; break;; esac; sleep 0.5; done
  [ $seen = 1 ] && ok "all=1 shows alert_on_hit=false hook" || bad "all=1 shows hook" "${a:0:80}"
  search() { req POST /api/search "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary "$1"; }
  nev() { grep -o '"webhook_id"' "$T/body" | wc -l; }
  chk "simple AND -> 200" 200 "$(search "{\"mode\":\"simple\",\"q\":\"cmd.exe AND powershell\",\"webhooks\":[\"$AID\"]}")"
  chk "simple AND finds 1 event" 1 "$(nev)"
  chk "simple OR -> 200" 200 "$(search "{\"mode\":\"simple\",\"q\":\"foo OR cmd.exe\",\"webhooks\":[\"$AID\"]}")"
  chk "simple OR finds 3 events" 3 "$(nev)"
  chk "simple dangling AND -> 400" 400 "$(search "{\"mode\":\"simple\",\"q\":\"foo AND\"}")"
  chk "nosql search -> 200" 200 "$(search "{\"mode\":\"nosql\",\"q\":\"{\\\"body.user\\\":\\\"root\\\"}\",\"webhooks\":[\"$AID\"]}")"
  chk "nosql search finds 1 event" 1 "$(nev)"
  chk "nosql \$where search -> 400" 400 "$(search "{\"mode\":\"nosql\",\"q\":\"{\\\"\$where\\\":\\\"1\\\"}\"}")"
  chk "delete rule 1 -> 204" 204 "$(req DELETE /api/rules/$R1 "${CK[@]}" "${CSRF[@]}")"
  chk "delete rule 2 -> 204" 204 "$(req DELETE /api/rules/$R2 "${CK[@]}" "${CSRF[@]}")"
  req DELETE /api/webhooks/$AID "${CK[@]}" "${CSRF[@]}" >/dev/null; req DELETE /api/webhooks/$BID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m3

# --- M4: GET /api/events/<id>, brace-less hex rules, cross-origin 403 (D21-D24) ---
m4() {
  local c a o HID HTOK RID EID JID N="e2e4-$$" i
  c=$(mk "{\"name\":\"$N\",\"description\":\"\",\"category\":\"misc\",\"alert_on_hit\":true}"); HID=$(json_get id); HTOK=$(json_get token)
  chk "M4 create webhook -> 201" 201 "$c"
  rule() { req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary "$1"; }
  chk "hex rule without braces -> 201" 201 "$(rule "{\"name\":\"$N-hex\",\"sources\":[\"$HID\"],\"mode\":\"hex\",\"pattern\":\"41 41 ?? 11 42\"}")"; RID=$(json_get id)
  chk "bad hex-mode rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"sources\":[\"$HID\"],\"mode\":\"hex\",\"pattern\":\"41 zz\"}")"
  chk "all-wildcard hex rule -> 400" 400 "$(rule "{\"name\":\"$N-wild\",\"sources\":[\"$HID\"],\"mode\":\"hex\",\"pattern\":\"?? ??\"}")"
  prop; printf 'xxAA\000\021Byy' > "$T/p_hex4"
  chk "ingest hex payload -> 202" 202 "$(req POST /hook/$HTOK -H 'Content-Type: application/octet-stream' --data-binary @"$T/p_hex4")"
  o=""; for i in 1 2 3 4 5 6; do   # alert row for this rule (alert objects are flat)
    req GET "/api/alerts?limit=200" "${CK[@]}" >/dev/null
    o=$(tr -d '\n' < "$T/body" | grep -o "{[^{}]*\"rule_name\":\"$N-hex\"[^{}]*}" | head -1); [ -n "$o" ] && break; sleep 0.5; done
  [ -n "$o" ] && ok "hex rule alert fires within 3 s" || bad "hex rule alert" "none"
  case $o in *'"mode":"hex"'*) ok "alert mode is hex";; *) bad "alert mode is hex" "${o:0:120}";; esac
  EID=$(echo "$o" | sed -n 's/.*"event_id":"\([0-9a-f]\{24\}\)".*/\1/p')
  chk "GET alert's event -> 200" 200 "$(req GET /api/events/${EID:-000000000000000000000000} "${CK[@]}")"
  grep -q "\"id\":\"$EID\"" "$T/body" && ok "event id matches alert event_id" || bad "event id matches" "$(head -c 80 "$T/body")"
  chk "ingest JSON -> 202" 202 "$(req POST /hook/$HTOK -H 'Content-Type: application/json' -d '{"user":"root","n":4}')"
  req GET "/api/events?webhook=$HID&limit=1" "${CK[@]}" >/dev/null
  JID=$(sed -n 's/.*"id":"\([0-9a-f]\{24\}\)".*/\1/p' "$T/body" | head -1)
  chk "GET /api/events/<id> -> 200" 200 "$(req GET /api/events/${JID:-000000000000000000000000} "${CK[@]}")"
  tr -d ' \n' < "$T/body" | grep -q '"body":{[^}]*"user":"root"' && ok "event has parsed body" || bad "event has parsed body" "$(head -c 120 "$T/body")"
  chk "GET /api/events/<unknown> -> 404" 404 "$(req GET /api/events/ffffffffffffffffffffffff "${CK[@]}")"
  grep -q not_found "$T/body" && ok "404 body not_found" || bad "404 body" "$(head -c 60 "$T/body")"
  chk "GET /api/events/<bad id> -> 400" 400 "$(req GET /api/events/nothex "${CK[@]}")"
  chk "GET /api/events/<id> no cookie -> 401" 401 "$(req GET /api/events/$JID)"
  srch() { req POST /api/search "${CK[@]}" "${CSRF[@]}" -H "Origin: $1" -H 'Content-Type: application/json' -d '{"mode":"simple","q":"root"}'; }
  chk "POST with Origin https://evil -> 403" 403 "$(srch https://evil)"
  grep -q forbidden_origin "$T/body" && ok "403 body forbidden_origin" || bad "403 body" "$(head -c 60 "$T/body")"
  chk "POST with Origin = https://<Host> -> 200" 200 "$(srch "https://${BASE#https://}")"
  chk "delete hex rule -> 204" 204 "$(req DELETE /api/rules/$RID "${CK[@]}" "${CSRF[@]}")"
  req DELETE /api/webhooks/$HID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m4

# --- M5: search (histogram, sort, cursor) + saved queries ---
m5() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M5 checks (jq missing)"; return; }
  chk "M5 create scoped webhook -> 201" 201 "$(mk '{"name":"e2e m5","description":"","category":"misc","alert_on_hit":false}')"
  local HID HTOK N=30 i now from to sq p1 p2
  HID=$(json_get id); HTOK=$(json_get token)
  for i in $(seq $N); do req POST /hook/$HTOK -H 'Content-Type: application/json' -d "{\"m5\":$i}" >/dev/null; done
  now=$(($(date +%s)*1000)); from=$((now-3600000)); to=$((now+60000))
  sq() { req POST /api/search "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  for _ in $(seq 20); do sq "{\"mode\":\"simple\",\"q\":\"\",\"webhooks\":[\"$HID\"],\"from\":$from,\"to\":$to,\"limit\":1}" >/dev/null
    [ "$(jq -r .total "$T/body")" = $N ] && break; sleep 0.25; done
  chk "M5 blank-q histogram search -> 200" 200 "$(sq "{\"mode\":\"simple\",\"q\":\"\",\"webhooks\":[\"$HID\"],\"from\":$from,\"to\":$to,\"limit\":$N,\"histogram\":{\"buckets\":10}}")"
  chk "M5 total == ingested, exact" "$N true" "$(jq -r '"\(.total) \(.total_exact)"' "$T/body")"
  chk "M5 histogram counts sum == total" $N "$(jq '.histogram.counts | add' "$T/body")"
  chk "M5 histogram 10 buckets, step_ms = ceil(span/N)" "10 $(( (to-from+9)/10 ))" "$(jq -r '"\(.histogram.counts|length) \(.histogram.step_ms)"' "$T/body")"
  jq -r '.events[].id' "$T/body" > "$T/desc"
  chk "M5 desc order by received_at" true "$(jq '[.events[].received_at] as $a | $a == ($a|sort|reverse)' "$T/body")"
  sq "{\"mode\":\"simple\",\"q\":\"\",\"webhooks\":[\"$HID\"],\"from\":$from,\"to\":$to,\"limit\":$N,\"sort\":\"asc\"}" >/dev/null
  chk "M5 asc order by received_at" true "$(jq '[.events[].received_at] as $a | $a == ($a|sort)' "$T/body")"
  jq -r '.events[].id' "$T/body" | tac | cmp -s - "$T/desc" && ok "M5 asc == reverse(desc)" || bad "M5 asc == reverse(desc)" "id order differs"
  sq "{\"mode\":\"simple\",\"q\":\"\",\"webhooks\":[\"$HID\"],\"from\":$from,\"to\":$to,\"limit\":20}" >/dev/null
  p1=$(jq -r '.events[].id' "$T/body"); local CUR; CUR=$(jq -r '.next_cursor // empty' "$T/body")
  [ -n "$CUR" ] && ok "M5 page 1 has next_cursor" || bad "M5 page 1 next_cursor" "none"
  sq "{\"mode\":\"simple\",\"q\":\"\",\"webhooks\":[\"$HID\"],\"from\":$from,\"to\":$to,\"limit\":20,\"cursor\":$(jq -n --arg c "$CUR" '$c')}" >/dev/null
  p2=$(jq -r '.events[].id' "$T/body")
  chk "M5 page 2 = remaining 10, last page" "10 null" "$(jq -r '"\(.events|length) \(.next_cursor)"' "$T/body")"
  chk "M5 pages disjoint, cover all" $N "$(printf '%s\n%s\n' "$p1" "$p2" | sort -u | grep -c .)"
  local zs=""; for _ in $(seq 10); do sq "{\"mode\":\"simple\",\"q\":\"\",\"categories\":[\"misc\"],\"from\":$from,\"to\":$to,\"limit\":1}" >/dev/null; zs="$zs $(jq .total "$T/body")"; done
  [ "$(echo $zs | tr ' ' '\n' | sort -u | wc -l)" = 1 ] && [ "${zs##* }" -ge $N ] && ok "M5 category-scope search stable over 10 runs" || bad "M5 category-scope search stable over 10 runs" "totals:$zs"
  chk "M5 histogram without from/to -> 400" 400 "$(sq '{"mode":"simple","q":"","histogram":{"buckets":10}}')"
  local QID sv
  sv() { req POST /api/queries "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  chk "M5 save query -> 201" 201 "$(sv "{\"name\":\"e2e m5\",\"mode\":\"simple\",\"q\":\"m5\",\"webhooks\":[\"$HID\"],\"range\":{\"type\":\"relative\",\"ms\":3600000}}")"
  QID=$(json_get id)
  req GET /api/queries "${CK[@]}" >/dev/null
  chk "M5 saved query listed" 1 "$(jq --arg i "$QID" '[.[] | select(.id == $i and .name == "e2e m5")] | length' "$T/body")"
  chk "M5 save query bad range -> 400" 400 "$(sv '{"name":"x","mode":"simple","q":"","range":{"type":"relative","ms":5}}')"
  chk "M5 delete saved query -> 204" 204 "$(req DELETE /api/queries/${QID:-000000000000000000000000} "${CK[@]}" "${CSRF[@]}")"
  chk "M5 delete again -> 404" 404 "$(req DELETE /api/queries/${QID:-000000000000000000000000} "${CK[@]}" "${CSRF[@]}")"
  # D27: saved queries carry an optional sort ("desc"|"asc").
  c=$(sv "{\"name\":\"e2e m5 asc\",\"mode\":\"simple\",\"q\":\"\",\"sort\":\"asc\",\"webhooks\":[\"$HID\"],\"range\":{\"type\":\"relative\",\"ms\":3600000}}")
  QID=$(json_get id); chk "M5 save query with sort asc -> 201" 201 "$c"
  req GET /api/queries "${CK[@]}" >/dev/null
  chk "M5 saved query echoes sort asc" asc "$(jq -r --arg i "$QID" '.[] | select(.id == $i) | .sort' "$T/body")"
  chk "M5 delete sorted query -> 204" 204 "$(req DELETE /api/queries/${QID:-000000000000000000000000} "${CK[@]}" "${CSRF[@]}")"
  chk "M5 save query bad sort -> 400" 400 "$(sv "{\"name\":\"x\",\"mode\":\"simple\",\"q\":\"\",\"sort\":\"up\",\"webhooks\":[\"$HID\"],\"range\":{\"type\":\"relative\",\"ms\":3600000}}")"
  req DELETE /api/webhooks/$HID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m5

# --- M6-D: alert deletion (only ever deletes alerts this test created: every bulk filter is a window around them) ---
m6d() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M6-D checks (jq missing)"; return; }
  local c N="e2e-m6d-$$" HID HTOK RID mine ts i n t1 t2 t3 t4 aid
  chk "M6D create service webhook -> 201" 201 "$(mk "{\"name\":\"$N\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":false}")"   # D60: true would add hit alerts; D61: rules alert regardless
  HID=$(json_get id); HTOK=$(json_get token)
  chk "M6D create rule -> 201" 201 "$(req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"name\":\"$N\",\"sources\":[\"$HID\"],\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  RID=$(json_get id); prop
  for i in 1 2 3 4; do req POST /hook/$HTOK -H 'Content-Type: text/plain' -d "$N hit $i" >/dev/null; sleep 0.3; done
  # mine(): this webhook's alerts as "matched_at id" lines, oldest first
  mine() { req GET "/api/alerts?limit=200&all=1" "${CK[@]}" >/dev/null
    jq -r --arg w "$HID" '[.alerts[] | select(.webhook_id == $w)] | sort_by(.matched_at) | .[] | "\(.matched_at) \(.id)"' "$T/body"; }
  for _ in $(seq 20); do [ "$(mine | wc -l)" -ge 4 ] && break; sleep 0.25; done
  ts=$(mine | cut -d' ' -f1 | uniq); n=$(echo "$ts" | grep -c .)
  [ "$n" -ge 4 ] && ok "M6D 4 alerts at distinct times" || { bad "M6D 4 alerts at distinct times" "got $n"; return; }
  t1=$(echo "$ts" | sed -n 1p); t2=$(echo "$ts" | sed -n 2p); t3=$(echo "$ts" | sed -n 3p); t4=$(echo "$ts" | tail -1)
  del() { req POST /api/alerts/delete "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  # 400s first: none of these may delete anything
  chk "M6D bulk {} -> 400" 400 "$(del '{}')"
  chk "M6D bulk from>=to -> 400" 400 "$(del "{\"from\":$t2,\"to\":$t2}")"
  chk "M6D bulk categories field (removed, D48) -> 400" 400 "$(del "{\"categories\":[\"service\"],\"from\":$t1,\"to\":$((t4+1))}")"
  chk "M6D bulk unknown field -> 400" 400 "$(del "{\"from\":$t1,\"to\":$((t4+1)),\"webhook\":\"$HID\"}")"
  chk "M6D bulk bad JSON -> 400" 400 "$(del '{"from":')"
  c=$(req POST /api/alerts/delete "${CK[@]}" -H 'Content-Type: application/json' -d "{\"from\":$t1,\"to\":$((t4+1))}")
  case $c in 401|403) ok "M6D bulk w/o CSRF -> $c";; *) bad "M6D bulk w/o CSRF" "got $c";; esac
  chk "M6D delete bad id -> 400" 400 "$(req DELETE /api/alerts/xyz "${CK[@]}" "${CSRF[@]}")"
  chk "M6D 400s deleted nothing" 4 "$(mine | wc -l)"
  aid=$(mine | head -1 | cut -d' ' -f2)
  chk "M6D delete one -> 204" 204 "$(req DELETE /api/alerts/$aid "${CK[@]}" "${CSRF[@]}")"
  chk "M6D delete one again -> 404" 404 "$(req DELETE /api/alerts/$aid "${CK[@]}" "${CSRF[@]}")"
  grep -q not_found "$T/body" && ok "M6D 404 body not_found" || bad "M6D 404 body" "$(head -c 60 "$T/body")"
  # bulk deletes only when every alert in [t1, t4] is ours (a user alert landing in the window is never touched)
  req GET "/api/alerts?limit=200&all=1" "${CK[@]}" >/dev/null
  if [ "$(jq --arg w "$HID" --argjson a "$t1" --argjson b "$t4" '[.alerts[] | select(.matched_at >= $a and .matched_at <= $b and .webhook_id != $w)] | length' "$T/body")" != 0 ]; then
    echo "SKIP  M6D bulk deletes (foreign alerts inside the test window)"
  else
    chk "M6D bulk other rule + window -> deleted 0" '{"deleted":0}' "$(del "{\"rules\":[\"000000000000000000000000\"],\"from\":$t1,\"to\":$((t4+1))}" >/dev/null; tr -d '\n' < "$T/body")"
    chk "M6D bulk date [t2-1,t2] -> deleted 1 (to inclusive)" '{"deleted":1}' "$(del "{\"from\":$((t2-1)),\"to\":$t2}" >/dev/null; tr -d '\n' < "$T/body")"
    chk "M6D bulk rule + date [t3,t4] -> deleted 2" '{"deleted":2}' "$(del "{\"rules\":[\"$RID\"],\"from\":$t3,\"to\":$t4}" >/dev/null; tr -d '\n' < "$T/body")"
    chk "M6D no test alerts left" 0 "$(mine | wc -l)"
  fi
  for aid in $(mine | cut -d' ' -f2); do req DELETE /api/alerts/$aid "${CK[@]}" "${CSRF[@]}" >/dev/null; done
  req DELETE /api/rules/$RID "${CK[@]}" "${CSRF[@]}" >/dev/null; req DELETE /api/webhooks/$HID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m6d

# --- M6-B basic rules v2 (D36: fire iff any present term hits AND no absent term hits) ---
m6b() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M6-B checks (jq missing)"; return; }
  local N="e2e-m6b-$$" HID HTOK RB RL i n offs br
  chk "M6B create webhook -> 201" 201 "$(mk "{\"name\":\"$N\",\"description\":\"\",\"category\":\"misc\",\"alert_on_hit\":true}")"
  HID=$(json_get id); HTOK=$(json_get token)
  rule() { req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary "$1"; }
  chk "M6B basic rule present[A,B] absent[C] -> 201" 201 "$(rule "{\"name\":\"$N\",\"sources\":[\"$HID\"],\"mode\":\"basic\",\"present\":[\"$N-A\",\"$N-B\"],\"absent\":[\"$N-C\"]}")"; RB=$(json_get id)
  chk "M6B legacy simple rule -> 201" 201 "$(rule "{\"name\":\"$N-legacy\",\"sources\":[\"$HID\"],\"mode\":\"simple\",\"pattern\":\"$N-L\"}")"; RL=$(json_get id)
  req GET /api/rules "${CK[@]}" >/dev/null
  chk "M6B GET returns present/absent" "[\"$N-A\",\"$N-B\"] [\"$N-C\"]" \
    "$(jq -c --arg id "$RB" '(if type=="array" then . else .rules end)[] | select(.id==$id) | .present, .absent' "$T/body" | tr '\n' ' ' | sed 's/ $//')"
  chk "M6B 0 present -> 400" 400 "$(rule "{\"name\":\"$N-x\",\"sources\":[\"$HID\"],\"mode\":\"basic\",\"present\":[]}")"
  br=$(for i in $(seq 17); do printf '"t%02d",' "$i"; done)
  chk "M6B 17 present -> 400" 400 "$(rule "{\"name\":\"$N-x\",\"sources\":[\"$HID\"],\"mode\":\"basic\",\"present\":[${br%,}]}")"
  chk "M6B all-wildcard term -> 400" 400 "$(rule "{\"name\":\"$N-x\",\"sources\":[\"$HID\"],\"mode\":\"basic\",\"present\":[\"ok\",\"???\"]}")"
  grep -q 'present\[1\]' "$T/body" && ok "M6B 400 reason names present[1]" || bad "M6B 400 reason" "$(head -c 80 "$T/body")"
  chk "M6B unknown field -> 400" 400 "$(rule "{\"name\":\"$N-x\",\"sources\":[\"$HID\"],\"mode\":\"basic\",\"present\":[\"a1\"],\"evil\":1}")"
  prop
  # offsets tell the payloads apart: A-only at 2, A+C at 0 (must not fire), B-only at 4, legacy at 1
  for b in "xx$N-A" "$N-A and $N-C" "yyyy$N-B" "z$N-L"; do
    req POST /hook/$HTOK -H 'Content-Type: text/plain' --data-binary "$b" >/dev/null; done
  mineb() { req GET "/api/alerts?limit=200&all=1" "${CK[@]}" >/dev/null
    jq -r --arg w "$HID" --arg r "$1" '[.alerts[] | select(.webhook_id==$w and .rule_name==$r) | "\(.mode):\(.offset)"] | sort | join(" ")' "$T/body"; }
  for i in $(seq 20); do [ -n "$(mineb "$N-legacy")" ] && [ "$(mineb "$N" | wc -w)" -ge 2 ] && break; sleep 0.25; done
  sleep 0.5   # a late wrong alert (A+C) would show up here
  chk "M6B basic alerts: A-only + B-only, not A+C" "basic:2 basic:4" "$(mineb "$N")"
  [ -n "$(mineb "$N-legacy")" ] && ok "M6B legacy simple rule still alerts ($(mineb "$N-legacy"))" || bad "M6B legacy rule alert" "none"
  for i in $(req GET "/api/alerts?limit=200&all=1" "${CK[@]}" >/dev/null; jq -r --arg w "$HID" '.alerts[]|select(.webhook_id==$w)|.id' "$T/body"); do
    req DELETE /api/alerts/$i "${CK[@]}" "${CSRF[@]}" >/dev/null; done
  req DELETE /api/rules/$RB "${CK[@]}" "${CSRF[@]}" >/dev/null; req DELETE /api/rules/$RL "${CK[@]}" "${CSRF[@]}" >/dev/null
  req DELETE /api/webhooks/$HID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m6b

# --- M6-I through nginx: X-Real-IP overwritten; D67: front door is :8080 only, legacy :8443/:443 refused, their Origins 403 ---
m6i() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M6-I checks (jq missing)"; return; }
  local N="e2e-m6i-$$" HID HTOK H P o
  H=${BASE#https://}; H=${H%%/*}; P=443; case $H in *:*) P=${H##*:};; esac; H=${H%%:*}
  chk "M6I create webhook -> 201" 201 "$(mk "{\"name\":\"$N\",\"description\":\"\",\"category\":\"misc\",\"alert_on_hit\":false}")"
  HID=$(json_get id); HTOK=$(json_get token); prop
  chk "M6I hook with spoofed X-Real-IP -> 202" 202 "$(req POST /hook/$HTOK -H 'X-Real-IP: 6.6.6.6' -H 'X-Forwarded-For: 7.7.7.7' -d spoof)"
  req GET "/api/events?webhook=$HID&limit=5" "${CK[@]}" >/dev/null
  chk "M6I events.src_ip is the real peer" 127.0.0.1 "$(jq -r '.events[0].src_ip' "$T/body")"
  for o in 8443 443; do
    [ "$o" = "$P" ] && continue   # BASE itself uses that port: nothing legacy to probe
    chk "M6I legacy :$o refused (D67)" 000 "$(curl -sk -m 5 -o /dev/null -w '%{http_code}' -d via$o "https://$H:$o/hook/$HTOK")"
  done
  for o in "https://$H:8443" "https://$H"; do
    [ "$o" = "${BASE%/}" ] && continue
    chk "M6I POST with legacy Origin $o -> 403" 403 "$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "${CK[@]}" "${CSRF[@]}" -H "Origin: $o" \
      -H 'Content-Type: application/json' -d '{"mode":"simple","q":"x"}' "$BASE/api/search")"
  done
  req GET / >/dev/null
  tr -d '\r' < "$T/hdr" | grep -qix 'server: nginx' && ok "M6I Server header has no version" || bad "M6I Server header" "$(grep -i '^server:' "$T/hdr")"
  req DELETE /api/webhooks/$HID "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m6i

# --- M8 (D50): rules scoped to telemetry sources, alerts grouped / deleted by rule ---
m8() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M8 checks (jq missing)"; return; }
  local N="e2e-m8-$$" A ATOK B BTOK R1 R2 R3 n
  rpost() { req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  chk "M8 create webhook A -> 201" 201 "$(mk "{\"name\":\"$N-a\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":false}")"
  A=$(json_get id); ATOK=$(json_get token)
  chk "M8 create webhook B -> 201" 201 "$(mk "{\"name\":\"$N-b\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":false}")"
  B=$(json_get id); BTOK=$(json_get token)
  chk "M8 rule without sources -> 400" 400 "$(rpost "{\"name\":\"$N\",\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  chk "M8 rule sources [] -> 400" 400 "$(rpost "{\"name\":\"$N\",\"sources\":[],\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  chk "M8 rule categories field -> 400" 400 "$(rpost "{\"name\":\"$N\",\"sources\":[\"$A\"],\"categories\":[\"service\"],\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  chk "M8 rule unknown source -> 400" 400 "$(rpost "{\"name\":\"$N\",\"sources\":[\"000000000000000000000000\"],\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  grep -q unknown_source "$T/body" && ok "M8 400 body unknown_source" || bad "M8 400 body" "$(head -c 60 "$T/body")"
  chk "M8 rule R1 sources [A] -> 201" 201 "$(rpost "{\"name\":\"$N-r1\",\"sources\":[\"$A\"],\"mode\":\"simple\",\"pattern\":\"$N\"}")"
  R1=$(json_get id); prop
  req POST /hook/$ATOK -H 'Content-Type: text/plain' -d "$N hit" >/dev/null
  req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "$N hit" >/dev/null
  r1alerts() { req GET "/api/alerts?limit=200&all=1&rules=$R1" "${CK[@]}" >/dev/null; }
  for _ in $(seq 20); do r1alerts; [ "$(jq '.alerts|length' "$T/body")" -ge 1 ] && break; sleep 0.25; done
  sleep 1; r1alerts
  chk "M8 ?rules=R1 -> only R1 alerts" 0 "$(jq --arg r "$R1" '[.alerts[]|select(.rule_id != $r)]|length' "$T/body")"
  chk "M8 source scoping: alert from A only" "1 $A" "$(jq -r '"\(.alerts|length) \(.alerts[0].webhook_id)"' "$T/body")"
  req GET "/api/alerts?limit=200&all=1" "${CK[@]}" >/dev/null
  chk "M8 no alert from unlisted webhook B" 0 "$(jq --arg w "$B" '[.alerts[]|select(.webhook_id == $w)]|length' "$T/body")"
  chk "M8 GET /api/alerts/groups -> 200" 200 "$(req GET /api/alerts/groups "${CK[@]}")"
  chk "M8 group R1 name+count" "$N-r1 1" "$(jq -r --arg r "$R1" '.[]|select(.rule_id == $r)|"\(.rule_name) \(.count)"' "$T/body")"
  del() { req POST /api/alerts/delete "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  chk "M8 delete rules [] -> 400" 400 "$(del '{"rules":[]}')"
  chk "M8 delete rules [xyz] -> 400" 400 "$(del '{"rules":["xyz"]}')"
  chk "M8 delete by rules [R1] -> deleted 1" '{"deleted":1}' "$(del "{\"rules\":[\"$R1\"]}" >/dev/null; tr -d '\n' < "$T/body")"
  req GET /api/alerts/groups "${CK[@]}" >/dev/null
  chk "M8 group R1 gone" 0 "$(jq --arg r "$R1" '[.[]|select(.rule_id == $r)]|length' "$T/body")"
  # webhook delete: B is dropped from every rule; a rule left with no sources is disabled
  chk "M8 rule R2 sources [B] -> 201" 201 "$(rpost "{\"name\":\"$N-r2\",\"sources\":[\"$B\"],\"mode\":\"simple\",\"pattern\":\"$N-x\"}")"
  R2=$(json_get id)
  chk "M8 rule R3 sources [A,B] -> 201" 201 "$(rpost "{\"name\":\"$N-r3\",\"sources\":[\"$A\",\"$B\"],\"mode\":\"simple\",\"pattern\":\"$N-y\"}")"
  R3=$(json_get id)
  chk "M8 delete webhook B -> 204" 204 "$(req DELETE /api/webhooks/$B "${CK[@]}" "${CSRF[@]}")"
  req GET /api/rules "${CK[@]}" >/dev/null
  chk "M8 R2 sources [] + disabled" '[] false' "$(jq -c -r --arg r "$R2" '.[]|select(.id == $r)|"\(.sources|tojson) \(.enabled)"' "$T/body")"
  chk "M8 R3 sources [A] + enabled" "[\"$A\"] true" "$(jq -c -r --arg r "$R3" '.[]|select(.id == $r)|"\(.sources|tojson) \(.enabled)"' "$T/body")"
  n=$(del "{\"rules\":[\"$R1\",\"$R2\",\"$R3\"]}")
  for r in $R1 $R2 $R3; do req DELETE /api/rules/$r "${CK[@]}" "${CSRF[@]}" >/dev/null; done
  req DELETE /api/webhooks/$A "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m8

# --- M9 (D51): PUT /api/rules/{id} = full replace, same validation as POST; collector picks it up like a create ---
m9() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M9 checks (jq missing)"; return; }
  local N="e2e-m9-$$" A ATOK B BTOK R CR c i na nb
  rpost() { req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  rput() { local r=$1; shift; req PUT "/api/rules/$r" "${@:1:$#-1}" -H 'Content-Type: application/json' -d "${!#}"; }   # id [curl args...] body
  rbody() { printf '{"name":"%s","sources":%s,"mode":"simple","pattern":"%s"}' "$1" "$2" "$3"; }
  chk "M9 create webhook A -> 201" 201 "$(mk "{\"name\":\"$N-a\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":true}")"
  A=$(json_get id); ATOK=$(json_get token)
  chk "M9 create webhook B -> 201" 201 "$(mk "{\"name\":\"$N-b\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":true}")"
  B=$(json_get id); BTOK=$(json_get token)
  chk "M9 rule sources [A] -> 201" 201 "$(rpost "$(rbody "$N-r" "[\"$A\"]" "$N-p")")"
  R=$(json_get id); req GET /api/rules "${CK[@]}" >/dev/null   # POST returns only {"id"}
  CR=$(jq -c --arg r "$R" '.[]|select(.id == $r)|.created_at' "$T/body")
  echo "ID    M9 webhook A=$A B=$B rule=$R" >&2
  # auth / CSRF
  chk "M9 PUT no cookie -> 401" 401 "$(rput "$R" "${CSRF[@]}" "$(rbody "$N-r" "[\"$B\"]" "$N-p")")"
  c=$(rput "$R" "${CK[@]}" "$(rbody "$N-r" "[\"$B\"]" "$N-p")")
  case $c in 401|403) ok "M9 PUT w/o CSRF header -> $c";; *) bad "M9 PUT w/o CSRF header" "got $c";; esac
  # 404: unknown + malformed id, same body as DELETE 404
  req DELETE /api/rules/ffffffffffffffffffffffff "${CK[@]}" "${CSRF[@]}" >/dev/null; cp "$T/body" "$T/m9d404"
  chk "M9 PUT unknown id -> 404" 404 "$(rput ffffffffffffffffffffffff "${CK[@]}" "${CSRF[@]}" "$(rbody "$N-r" "[\"$A\"]" "$N-p")")"
  cmp -s "$T/body" "$T/m9d404" && ok "M9 PUT 404 body = DELETE 404 body" || bad "M9 PUT 404 body" "$(head -c 60 "$T/body")"
  chk "M9 PUT malformed id -> 404" 404 "$(rput nothex "${CK[@]}" "${CSRF[@]}" "$(rbody "$N-r" "[\"$A\"]" "$N-p")")"
  cmp -s "$T/body" "$T/m9d404" && ok "M9 PUT malformed-id 404 body = DELETE 404 body" || bad "M9 PUT malformed-id 404 body" "$(head -c 60 "$T/body")"
  # 400s: same status + body as POST for the same input
  m9bad() { # name body
    local pc; pc=$(rpost "$2"); cp "$T/body" "$T/m9p400"
    [ "$pc" = 400 ] || { bad "M9 POST $1 (reference) -> 400" "got $pc"; [ "$pc" = 201 ] && req DELETE "/api/rules/$(json_get id)" "${CK[@]}" "${CSRF[@]}" >/dev/null; }
    chk "M9 PUT $1 -> 400" 400 "$(rput "$R" "${CK[@]}" "${CSRF[@]}" "$2")"
    cmp -s "$T/body" "$T/m9p400" && ok "M9 PUT $1 400 body = POST body" || bad "M9 PUT $1 400 body" "PUT $(head -c 50 "$T/body") vs POST $(head -c 50 "$T/m9p400")"; }
  m9bad "empty sources" "$(rbody "$N-r" '[]' "$N-p")"
  m9bad "unknown source" "$(rbody "$N-r" '["000000000000000000000000"]' "$N-p")"
  m9bad "malformed source id" "$(rbody "$N-r" '["xyz"]' "$N-p")"
  m9bad "invalid hex pattern" "$(rbody "$N-r" "[\"$A\"]" '{ 41 zz }')"
  m9bad "nosql \$where" "{\"name\":\"$N-r\",\"sources\":[\"$A\"],\"mode\":\"nosql\",\"pattern\":\"{\\\"\$where\\\":\\\"1\\\"}\"}"
  req GET /api/rules "${CK[@]}" >/dev/null
  chk "M9 rejected PUTs left rule unchanged" "$N-r [\"$A\"]" "$(jq -c -r --arg r "$R" '.[]|select(.id == $r)|"\(.name) \(.sources|tojson)"' "$T/body")"
  # alert on A before the edit
  ralerts() { req GET "/api/alerts?limit=200&all=1&rules=$R" "${CK[@]}" >/dev/null; }
  cnt() { jq --arg w "$1" '[.alerts[]|select(.webhook_id == $w)]|length' "$T/body"; }
  prop; req POST /hook/$ATOK -H 'Content-Type: text/plain' -d "$N-p before edit" >/dev/null
  na=0; for _ in $(seq 20); do ralerts; na=$(cnt "$A"); [ "$na" -ge 1 ] && break; sleep 0.25; done
  chk "M9 hit on A before edit -> 1 alert" 1 "$na"
  # happy path: sources [A] -> [B]
  chk "M9 PUT sources [B] -> 200" 200 "$(rput "$R" "${CK[@]}" "${CSRF[@]}" "$(rbody "$N-r" "[\"$B\"]" "$N-p")")"
  chk "M9 PUT returns updated rule" "$R $N-r [\"$B\"] $N-p" "$(jq -c -r '"\(.id) \(.name) \(.sources|tojson) \(.pattern)"' "$T/body")"
  chk "M9 PUT keeps created" "$CR" "$(jq -c '.created_at' "$T/body")"
  req GET /api/rules "${CK[@]}" >/dev/null
  chk "M9 list shows new sources" "[\"$B\"]" "$(jq -c -r --arg r "$R" '.[]|select(.id == $r)|.sources|tojson' "$T/body")"
  # wait (bounded, ~10 s) until the collector has the edit: a hit on B alerts
  prop; nb=0
  for i in $(seq 20); do req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "$N-p probe $i" >/dev/null
    sleep 0.5; ralerts; nb=$(cnt "$B"); [ "$nb" -ge 1 ] && break; done
  sleep 1; ralerts; nb=$(cnt "$B")   # settle: a slow scan may alert on more than one probe
  [ "$nb" -ge 1 ] && ok "M9 after edit: hit on B -> alert (probe $i)" || bad "M9 after edit: hit on B -> alert" "none within ~10 s"
  req POST /hook/$ATOK -H 'Content-Type: text/plain' -d "$N-p after edit" >/dev/null
  req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "$N-p after edit" >/dev/null   # B's alert = pipeline has moved past A's hit
  for _ in $(seq 20); do ralerts; [ "$(cnt "$B")" -gt "$nb" ] && break; sleep 0.25; done
  sleep 0.5; ralerts
  chk "M9 after edit: hit on B -> one more alert" $((nb+1)) "$(cnt "$B")"
  chk "M9 after edit: hit on A -> no new alert" 1 "$(cnt "$A")"
  # rename: the group label follows the current rule name; old alerts keep rule_id
  chk "M9 PUT rename -> 200" 200 "$(rput "$R" "${CK[@]}" "${CSRF[@]}" "$(rbody "$N-renamed" "[\"$B\"]" "$N-p")")"
  chk "M9 rename echoed" "$N-renamed" "$(jq -r '.name' "$T/body")"
  req GET /api/alerts/groups "${CK[@]}" >/dev/null
  chk "M9 group shows new name, all alerts kept" "$N-renamed $((nb+2))" "$(jq -r --arg r "$R" '.[]|select(.rule_id == $r)|"\(.rule_name) \(.count)"' "$T/body")"
  # cleanup (events stay, as in every block)
  req POST /api/alerts/delete "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"rules\":[\"$R\"]}" >/dev/null
  chk "M9 delete rule -> 204" 204 "$(req DELETE /api/rules/$R "${CK[@]}" "${CSRF[@]}")"
  req DELETE /api/webhooks/$A "${CK[@]}" "${CSRF[@]}" >/dev/null; req DELETE /api/webhooks/$B "${CK[@]}" "${CSRF[@]}" >/dev/null
}
m9

# --- M10 (D52-D55): alert closure is in place and immutable; archive = status=closed ---
m10() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M10 checks (jq missing)"; return; }
  local N="e2e-m10-$$" W WTOK R a1 a2 a3 a4 ca2 t0 t1 x
  cl()  { req POST "/api/alerts/$1/close" "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$2"; }
  bcl() { req POST /api/alerts/close "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  q()   { req GET "/api/alerts?limit=200&rules=$R${1:+&$1}" "${CK[@]}" >/dev/null; jq -r '[.alerts[].id]|join(" ")' "$T/body"; }   # ids in server order
  hits() { # n: post n hits, wait (bounded ~10 s) for n more open alerts
    local want=$(( $(q status=open | wc -w) + $1 )) k
    for k in $(seq "$1"); do req POST /hook/$WTOK -H 'Content-Type: text/plain' -d "$N-p $k" >/dev/null; done
    for k in $(seq 40); do [ "$(q status=open | wc -w)" -ge "$want" ] && break; sleep 0.25; done; }
  grp() { req GET /api/alerts/groups "${CK[@]}" >/dev/null; jq -r --arg r "$R" '.[]|select(.rule_id == $r)|.count' "$T/body"; }
  CL='{"closed_by_kind":"analyst","closed_by":"e2e","disposition":"benign","reasoning":"r"}'
  F1='{"closed_by_kind":"analyst","closed_by":"e2e analyst","disposition":"true_positive","reasoning":"seen in e2e","severity":"high","actions_taken":"none","iocs":["1.2.3.4","evil.example"],"ticket_ref":"T-1"}'
  chk "M10 create webhook -> 201" 201 "$(mk "{\"name\":\"$N\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":true}")"
  W=$(json_get id); WTOK=$(json_get token)
  chk "M10 rule -> 201" 201 "$(req POST /api/rules "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"name\":\"$N-r\",\"sources\":[\"$W\"],\"mode\":\"simple\",\"pattern\":\"$N-p\"}")"
  R=$(json_get id); echo "ID    M10 webhook=$W rule=$R" >&2
  prop; hits 6
  set -- $(q status=open | tr ' ' '\n' | tac); chk "M10 6 hits -> 6 open alerts" 6 $#
  a1=${1:-x}; a2=${2:-x}; a3=${3:-x}; a4=${4:-x}
  chk "M10 open alert has status open" open "$(jq -r '.alerts[0].status' "$T/body")"
  # auth
  chk "M10 close no cookie -> 401" 401 "$(req POST "/api/alerts/$a1/close" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$CL")"
  chk "M10 bulk close no cookie -> 401" 401 "$(req POST /api/alerts/close "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"ids\":[\"$a1\"],\"closure\":$CL}")"
  c=$(req POST "/api/alerts/$a1/close" "${CK[@]}" -H 'Content-Type: application/json' -d "$CL")
  case $c in 401|403) ok "M10 close w/o CSRF -> $c";; *) bad "M10 close w/o CSRF" "got $c";; esac
  # close one: every field echoed, closed_at server-set
  t0=$(date +%s%3N); chk "M10 close a1 -> 200" 200 "$(cl "$a1" "$F1")"; t1=$(date +%s%3N)
  chk "M10 close body" '{"closed":1}' "$(jq -c . "$T/body")"
  q status=closed >/dev/null
  chk "M10 archive echoes all fields" "$(jq -cS . <<<"$F1")" "$(jq -cS --arg i "$a1" '.alerts[]|select(.id == $i)|.closure|del(.closed_at)' "$T/body")"
  chk "M10 archived alert status closed" closed "$(jq -r --arg i "$a1" '.alerts[]|select(.id == $i)|.status' "$T/body")"
  x=$(jq --arg i "$a1" --argjson lo $((t0-60000)) --argjson hi $((t1+60000)) '.alerts[]|select(.id == $i)|.closure.closed_at|type == "number" and . >= $lo and . <= $hi' "$T/body")
  chk "M10 closed_at is a number near now (ms)" true "$x"
  chk "M10 close again -> 409" 409 "$(cl "$a1" "$CL")"
  grep -q already_closed "$T/body" && ok "M10 409 body already_closed" || bad "M10 409 body" "$(head -c 60 "$T/body")"
  chk "M10 close unknown id -> 404" 404 "$(cl ffffffffffffffffffffffff "$CL")"; cp "$T/body" "$T/m10u"
  chk "M10 close malformed id -> 404" 404 "$(cl nothex "$CL")"
  cmp -s "$T/body" "$T/m10u" && ok "M10 malformed-id 404 body = unknown-id body" || bad "M10 404 bodies" "$(head -c 60 "$T/body")"
  # D54 validation, on open a2; none may close it
  v() { chk "M10 close $1 -> 400" 400 "$(cl "$a2" "$(jq -c "$2" <<<"$CL")")"; }
  v "reasoning not a string" '.reasoning=1'   # D63: absent fields are fine, supplied ones still validated
  v "empty closed_by" '.closed_by=""'
  v "bad disposition" '.disposition="maybe"'
  v "bad closed_by_kind" '.closed_by_kind="robot"'
  v "bad severity" '.severity="huge"'
  v "unknown key" '.evil=1'
  v "client closed_at" '.closed_at=1'
  v "ai_confidence with analyst" '.ai_confidence=50'
  v "ai_confidence 101" '.closed_by_kind="ai"|.ai_confidence=101'
  v "65 iocs" '.iocs=[range(65)|"x\(.)"]'
  v "reasoning 8193" '.reasoning=("a"*8193)'
  case " $(q status=open) " in *" $a2 "*) ok "M10 400s left a2 open";; *) bad "M10 400s left a2 open" "a2 not open";; esac
  # boundaries accepted: AI close, confidence 100, 64 iocs, reasoning 8192
  sleep 0.05; chk "M10 AI close at limits -> 200" 200 "$(cl "$a2" "$(jq -c '.closed_by_kind="ai"|.closed_by="e2e-agent/model"|.disposition="false_positive"|.ai_confidence=100|.iocs=[range(64)|"x\(.)"]|.reasoning=("a"*8192)' <<<"$CL")")"
  # bulk by ids: counts open ones only
  sleep 0.05; chk "M10 bulk close ids -> 200" 200 "$(bcl "{\"ids\":[\"$a3\",\"$a1\"],\"closure\":$CL}")"
  chk "M10 bulk ids counts only open" '{"closed":1}' "$(jq -c . "$T/body")"
  chk "M10 bulk ids+rules -> 400" 400 "$(bcl "{\"ids\":[\"$a4\"],\"rules\":[\"$R\"],\"closure\":$CL}")"
  chk "M10 bulk neither ids nor rules -> 400" 400 "$(bcl "{\"closure\":$CL}")"
  chk "M10 bulk bad closure -> 400" 400 "$(bcl "{\"ids\":[\"$a4\"],\"closure\":{\"disposition\":\"maybe\"}}")"
  chk "M10 bulk closure not an object -> 400" 400 "$(bcl "{\"ids\":[\"$a4\"],\"closure\":\"x\"}")"   # D63: no closure = defaults (M13 block)
  chk "M10 bulk 1001 ids -> 400" 400 "$(bcl "$(jq -nc --argjson c "$CL" '{ids:[range(1001)|("00000000000000000000000"+tostring)[-24:]],closure:$c}')")"
  case " $(q status=open) " in *" $a4 "*) ok "M10 bulk 400s left a4 open";; *) bad "M10 bulk 400s left a4 open" "a4 not open";; esac
  # archive list + filters (from/to on closure.closed_at)
  chk "M10 archive sorted closed_at desc" "$a3 $a2 $a1" "$(q status=closed)"
  ca2=$(jq --arg i "$a2" '.alerts[]|select(.id == $i)|.closure.closed_at' "$T/body")
  chk "M10 AI closure echoed" "ai 100 64 8192" "$(jq -r --arg i "$a2" '.alerts[]|select(.id == $i)|.closure|"\(.closed_by_kind) \(.ai_confidence) \(.iocs|length) \(.reasoning|length)"' "$T/body")"
  chk "M10 default list = open only" 3 "$(q | wc -w)"
  chk "M10 status=all -> open + closed" 6 "$(q status=all | wc -w)"
  chk "M10 filter disposition" "$a2" "$(q 'status=closed&disposition=false_positive')"
  chk "M10 filter closed_by_kind=ai" "$a2" "$(q 'status=closed&closed_by_kind=ai')"
  chk "M10 filter closed_by_kind=analyst" "$a3 $a1" "$(q 'status=closed&closed_by_kind=analyst')"
  chk "M10 filter from (closed_at)" "$a3" "$(q "status=closed&from=$((ca2+1))")"
  chk "M10 filter to (closed_at)" "$a1" "$(q "status=closed&to=$((ca2-1))")"
  chk "M10 groups count open only" 3 "$(grp)"
  # D53: deletes never touch closed alerts
  chk "M10 DELETE closed alert -> 409" 409 "$(req DELETE "/api/alerts/$a1" "${CK[@]}" "${CSRF[@]}")"
  grep -q already_closed "$T/body" && ok "M10 DELETE 409 body already_closed" || bad "M10 DELETE 409 body" "$(head -c 60 "$T/body")"
  req POST /api/alerts/delete "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"rules\":[\"$R\"]}" >/dev/null
  chk "M10 bulk delete removed open alerts" 0 "$(q status=open | wc -w)"
  chk "M10 bulk delete left closed intact" "$a3 $a2 $a1" "$(q status=closed)"
  # bulk by rules: closes only the open ones; groups then drop the rule
  hits 2
  chk "M10 bulk close rules -> 200" 200 "$(bcl "{\"rules\":[\"$R\"],\"closure\":$CL}")"
  chk "M10 bulk rules counts only open" '{"closed":2}' "$(jq -c . "$T/body")"
  chk "M10 bulk rules again -> closed 0" '{"closed":0}' "$(bcl "{\"rules\":[\"$R\"],\"closure\":$CL}" >/dev/null; jq -c . "$T/body")"
  chk "M10 groups omit fully closed rule" "" "$(grp)"
  echo "ID    M10 closed alerts (immutable, left in archive): $(q status=closed)" >&2
  chk "M10 delete rule -> 204" 204 "$(req DELETE /api/rules/$R "${CK[@]}" "${CSRF[@]}")"
  req DELETE /api/webhooks/$W "${CK[@]}" "${CSRF[@]}" >/dev/null
  # D57 retention policy; expected value from the conf (default 30)
  chk "M10-R policy no cookie -> 401" 401 "$(req GET /api/archive/policy)"
  chk "M10-R policy -> 200" 200 "$(req GET /api/archive/policy "${CK[@]}")"
  x=$(sed -n 's/^archive_retention_days=//p' "$CONF" | head -1)
  chk "M10-R policy body = conf" "{\"retention_days\":${x:-30}}" "$(jq -c . "$T/body")"
}
m10

# --- M13 (D60-D65): hit alerts, webhook PATCH, email fields, optional closure, notify status.
# ZERO real emails: never POST /api/notify/test with a cookie, and email_on_alert=true only on objects that never
# receive events (webhook Z and a rule whose only source is Z). notify/status is re-read after every phase: any rise
# of sent_last_day or pending aborts the run.
m13() {
  [ $HAVE_JQ = 1 ] || { echo "SKIP  M13 checks (jq missing)"; return; }
  local N="e2e-m13-$$" S0 P0 H HTOK B BTOK Z F FTOK R RZ a ids x k n i c t0 LOG L0 sup
  chk "M13 notify/status no cookie -> 401" 401 "$(req GET /api/notify/status)"
  chk "M13 notify/test no cookie -> 401" 401 "$(req POST /api/notify/test "${CSRF[@]}" -H 'Content-Type: application/json' -d '{}')"
  chk "M13 notify/status -> 200" 200 "$(req GET /api/notify/status "${CK[@]}")"
  chk "M13 notify/status keys (D65)" '["cap_reached","configured","default_to","enabled","from","last_error","last_sent_at","max_per_day","pending","send_log_ok","sent_last_day","throttle_ms"]' "$(jq -c 'keys' "$T/body")"
  chk "M13 notify/status types" 'boolean boolean string string number number number boolean boolean number' \
    "$(jq -r '[.enabled,.configured,.default_to,.from,.throttle_ms,.max_per_day,.sent_last_day,.send_log_ok,.cap_reached,.pending]|map(type)|join(" ")' "$T/body")"
  S0=$(jq -r .sent_last_day "$T/body"); P0=$(jq -r .pending "$T/body")
  echo "INFO  M13 notify/status start: sent_last_day=$S0 pending=$P0" >&2
  guard() { # phase: abort the whole run if the mailer could have sent anything
    req GET /api/notify/status "${CK[@]}" >/dev/null
    local s p; s=$(jq -r '.sent_last_day // "x"' "$T/body"); p=$(jq -r '.pending // "x"' "$T/body")
    if [ "$s" = "$S0" ] && [ "$p" -le "$P0" ] 2>/dev/null; then ok "M13 no email after $1 (sent_last_day=$s pending=$p)"
    else bad "M13 EMAIL GUARD after $1" "sent_last_day $S0->$s pending $P0->$p"; echo "ABORT M13: notify counters rose" >&2; exit 3; fi; }
  al()  { req GET "/api/alerts?limit=500&$1" "${CK[@]}" >/dev/null; }
  nal() { al "$1"; jq '.alerts|length' "$T/body"; }
  cl()  { req POST "/api/alerts/$1/close" "${CK[@]}" "${CSRF[@]}" "${@:2}"; }
  bcl() { req POST /api/alerts/close "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$1"; }
  pat() { req PATCH "/api/webhooks/$1" "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$2"; }
  wh()  { req GET /api/webhooks "${CK[@]}" >/dev/null; jq -c --arg i "$1" ".[]|select(.id == \$i)|$2" "$T/body"; }
  rl()  { req GET /api/rules "${CK[@]}" >/dev/null; jq -c --arg i "$1" ".[]|select(.id == \$i)|$2" "$T/body"; }
  rule() { req "$1" "/api/rules${2:+/$2}" "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "$3"; }
  waitn() { # want query: poll ~8 s until the query returns >= want alerts; prints the count
    local k m=0; for k in $(seq 32); do m=$(nal "$2"); [ "$m" -ge "$1" ] && break; sleep 0.25; done; echo "$m"; }
  TST='{"disposition":"test","reasoning":"e2e M13 cleanup"}'

  # ---- webhook email fields + PATCH, on Z (never receives events) ----
  chk "M13 create Z email_on_alert+email_to -> 201" 201 "$(mk "{\"name\":\"$N-z\",\"description\":\"d0\",\"category\":\"misc\",\"alert_on_hit\":false,\"email_on_alert\":true,\"email_to\":\"e2e-z@example.com\"}")"
  Z=$(json_get id)
  chk "M13 Z listed with email fields" '[false,true,"e2e-z@example.com"]' "$(wh "$Z" '[.alert_on_hit,.email_on_alert,.email_to]')"
  chk "M13 webhook default email_on_alert false" 201 "$(mk "{\"name\":\"$N-h\",\"description\":\"\",\"category\":\"service\",\"alert_on_hit\":true}")"
  H=$(json_get id); HTOK=$(json_get token)
  chk "M13 H email_on_alert=false, no email_to" '[true,false,null]' "$(wh "$H" '[.alert_on_hit,.email_on_alert,.email_to]')"
  for x in '"email_to":"no-at-sign"' '"email_to":"a b@example.com"' '"email_to":"a@b.example\r\nBcc: x@y.example"' \
           '"email_to":"a@b.example,c@d.example"' '"email_to":"<a@b.example>"' '"email_on_alert":"yes"' '"email_to":7'; do
    chk "M13 create webhook {$x} -> 400" 400 "$(mk "{\"name\":\"$N-bad\",\"description\":\"\",\"category\":\"misc\",$x}")"; done
  chk "M13 create webhook email_to 255 chars -> 400" 400 "$(mk "{\"name\":\"$N-bad\",\"description\":\"\",\"category\":\"misc\",\"email_to\":\"$(head -c 243 /dev/zero | tr '\0' a)@example.com\"}")"
  chk "M13 PATCH no cookie -> 401" 401 "$(req PATCH "/api/webhooks/$Z" "${CSRF[@]}" -H 'Content-Type: application/json' -d '{"description":"x"}')"
  c=$(req PATCH "/api/webhooks/$Z" "${CK[@]}" -H 'Content-Type: application/json' -d '{"description":"x"}')
  case $c in 401|403) ok "M13 PATCH w/o CSRF -> $c";; *) bad "M13 PATCH w/o CSRF" "got $c";; esac
  chk "M13 PATCH description -> 200" 200 "$(pat "$Z" '{"description":"d1"}')"
  chk "M13 PATCH 200 body = the webhook" "[\"$Z\",\"d1\",true,\"e2e-z@example.com\"]" "$(jq -c '(if type == "array" then .[0] else . end)|[.id,.description,.email_on_alert,.email_to]' "$T/body")"
  chk "M13 PATCH email_to -> 200" 200 "$(pat "$Z" '{"email_to":"e2e-z2@example.com"}')"
  chk "M13 PATCH email_to listed" '"e2e-z2@example.com"' "$(wh "$Z" .email_to)"
  chk "M13 PATCH email_to \"\" -> 200" 200 "$(pat "$Z" '{"email_to":""}')"
  chk "M13 PATCH email_to \"\" unsets it" 'null' "$(wh "$Z" .email_to)"
  chk "M13 PATCH {} -> 200" 200 "$(pat "$Z" '{}')"
  for x in '"name":"n"' '"category":"misc"' '"transport":"websocket"' '"token":"AAAA"' '"evil":1' '"email_to":"bad"' '"alert_on_hit":1' '"email_on_alert":null'; do
    chk "M13 PATCH {$x} -> 400" 400 "$(pat "$Z" "{$x}")"; done
  chk "M13 PATCH 400s changed nothing" "[\"$N-z\",\"misc\",\"d1\",false,true,null]" "$(wh "$Z" '[.name,.category,.description,.alert_on_hit,.email_on_alert,.email_to]')"
  chk "M13 PATCH unknown id -> 404" 404 "$(pat ffffffffffffffffffffffff '{"description":"x"}')"
  c=$(pat nothex '{"description":"x"}'); case $c in 400|404) ok "M13 PATCH malformed id -> $c";; *) bad "M13 PATCH malformed id" "got $c";; esac
  chk "M13 PATCH not JSON -> 400" 400 "$(pat "$Z" 'nope')"

  # ---- rule email fields, on RZ (sources [Z] only: never matches anything) ----
  chk "M13 rule email fields -> 201" 201 "$(rule POST '' "{\"name\":\"$N-rz\",\"sources\":[\"$Z\"],\"mode\":\"simple\",\"pattern\":\"$N-never\",\"email_on_alert\":true,\"email_to\":\"e2e-r@example.com\"}")"
  RZ=$(json_get id)
  chk "M13 rule email fields listed" '[true,"e2e-r@example.com"]' "$(rl "$RZ" '[.email_on_alert,.email_to]')"
  chk "M13 rule bad email_to -> 400" 400 "$(rule POST '' "{\"name\":\"$N-rb\",\"sources\":[\"$Z\"],\"mode\":\"simple\",\"pattern\":\"x\",\"email_to\":\"a@b\\r\\nX: y\"}")"
  chk "M13 rule PUT email_to -> 200" 200 "$(rule PUT "$RZ" "{\"name\":\"$N-rz\",\"sources\":[\"$Z\"],\"mode\":\"simple\",\"pattern\":\"$N-never\",\"email_to\":\"e2e-r2@example.com\"}")"
  chk "M13 rule PUT without email_on_alert keeps it" '[true,"e2e-r2@example.com"]' "$(rl "$RZ" '[.email_on_alert,.email_to]')"
  chk "M13 rule PUT email_to \"\" -> 200" 200 "$(rule PUT "$RZ" "{\"name\":\"$N-rz\",\"sources\":[\"$Z\"],\"mode\":\"simple\",\"pattern\":\"$N-never\",\"email_on_alert\":false,\"email_to\":\"\"}")"
  chk "M13 rule PUT email off + email_to unset" '[false,null]' "$(rl "$RZ" '[.email_on_alert,.email_to]')"
  chk "M13 rule PUT bad email_on_alert -> 400" 400 "$(rule PUT "$RZ" "{\"name\":\"$N-rz\",\"sources\":[\"$Z\"],\"mode\":\"simple\",\"pattern\":\"$N-never\",\"email_on_alert\":\"no\"}")"
  chk "M13 delete RZ -> 204" 204 "$(req DELETE /api/rules/$RZ "${CK[@]}" "${CSRF[@]}")"
  chk "M13 PATCH Z email off -> 200" 200 "$(pat "$Z" '{"email_on_alert":false}')"
  chk "M13 delete Z -> 204" 204 "$(req DELETE /api/webhooks/$Z "${CK[@]}" "${CSRF[@]}")"
  guard "email-field phase"

  # ---- hit alerts on H (alert_on_hit=true, email off) ----
  prop
  for k in 1 2 3 4 5; do req POST /hook/$HTOK -H 'Content-Type: text/plain' -d "$N hit $k" >/dev/null; done
  chk "M13 5 events -> 5 hit alerts (webhook_id=&kind=hit)" 5 "$(waitn 5 "webhook_id=$H&kind=hit")"
  chk "M13 hit alert shape" "true hit null Endpoint hit hit $H service true open null" \
    "$(jq -r '.alerts[0]|"\(.event_id|test("^[0-9a-f]{24}$")) \(.kind) \(.rule_id) \(.rule_name) \(.mode) \(.webhook_id) \(.category) \(.notify) \(.status) \(.email_state)"' "$T/body")"
  chk "M13 all 5 hit alerts kind hit, no email_state" "5 5" "$(jq -r '[([.alerts[]|select(.kind == "hit")]|length), ([.alerts[]|select(.email_state == null)]|length)]|join(" ")' "$T/body")"
  chk "M13 webhook= alias same 5" 5 "$(nal "webhook=$H&kind=hit")"
  chk "M13 kind=rule on H -> 0" 0 "$(nal "webhook_id=$H&kind=rule")"
  chk "M13 bad kind -> 400" 400 "$(req GET "/api/alerts?kind=bogus" "${CK[@]}")"
  req GET /api/alerts/groups "${CK[@]}" >/dev/null
  chk "M13 groups: hit entry for H" "[\"hit\",null,\"$H\",\"$N-h\",5]" "$(jq -c --arg w "$H" '.[]|select(.kind == "hit" and .webhook_id == $w)|[.kind,.rule_id,.webhook_id,.webhook_name,.count]' "$T/body")"
  # ---- D66: GET /api/alerts/{id} (one alert, same shape as a list item) ----
  al "webhook_id=$H&kind=hit"; a=$(jq -r '.alerts[0].id' "$T/body"); x=$(jq -cS '.alerts[0]' "$T/body")
  chk "M13 GET alert/{id} -> 200" 200 "$(req GET "/api/alerts/$a" "${CK[@]}")"
  chk "M13 GET alert/{id} = its list item" "$x" "$(jq -cS . "$T/body")"
  chk "M13 GET alert/{id} kind hit, H, open" "$a hit $H open" "$(jq -r '"\(.id) \(.kind) \(.webhook_id) \(.status)"' "$T/body")"
  chk "M13 GET alert/{id} no email_* keys when never emailed" "" "$(jq -r 'keys|map(select(startswith("email_")))|join(",")' "$T/body")"
  chk "M13 GET alert/{id} no cookie -> 401" 401 "$(req GET "/api/alerts/$a")"
  chk "M13 GET alert/nothex -> 400" 400 "$(req GET /api/alerts/nothex "${CK[@]}")"
  chk "M13 GET alert/{23 hex} -> 400" 400 "$(req GET "/api/alerts/${a:0:23}" "${CK[@]}")"
  chk "M13 GET alert/{25 hex} -> 400" 400 "$(req GET "/api/alerts/${a}0" "${CK[@]}")"
  chk "M13 GET alert/{unknown} -> 404" 404 "$(req GET /api/alerts/ffffffffffffffffffffffff "${CK[@]}")"
  chk "M13 GET alert/{id}/extra -> 404" 404 "$(req GET "/api/alerts/$a/extra" "${CK[@]}")"
  chk "M13 GET alert/{id}/ -> 404" 404 "$(req GET "/api/alerts/$a/" "${CK[@]}")"
  chk "M13 GET alert/{id}?x=1 -> 400" 400 "$(req GET "/api/alerts/$a?x=1" "${CK[@]}")"
  chk "M13 GET alerts/groups still the groups list" "200 array" "$(req GET /api/alerts/groups "${CK[@]}") $(jq -r type "$T/body")"
  # ---- D61: rule alerts on B (alert_on_hit=false) ----
  chk "M13 create B alert_on_hit=false -> 201" 201 "$(mk "{\"name\":\"$N-b\",\"description\":\"\",\"category\":\"network\",\"alert_on_hit\":false}")"
  B=$(json_get id); BTOK=$(json_get token)
  chk "M13 rule on B -> 201" 201 "$(rule POST '' "{\"name\":\"$N-r\",\"sources\":[\"$B\"],\"mode\":\"simple\",\"pattern\":\"$N-rp\"}")"
  R=$(json_get id); echo "ID    M13 H=$H B=$B R=$R" >&2
  prop; req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "x $N-rp y" >/dev/null
  req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "no match here" >/dev/null
  chk "M13 rule alert on alert_on_hit=false hook in default list" 1 "$(waitn 1 "rules=$R")"
  chk "M13 rule alert shape" "rule $R $N-r true $B" "$(jq -r '.alerts[0]|"\(.kind) \(.rule_id) \(.rule_name) \(.notify) \(.webhook_id)"' "$T/body")"
  sleep 0.5; chk "M13 no hit alerts on alert_on_hit=false hook" 0 "$(nal "webhook_id=$B&kind=hit")"
  req GET /api/alerts/groups "${CK[@]}" >/dev/null
  chk "M13 groups: rule entry kind rule" "[\"rule\",\"$R\",1]" "$(jq -c --arg r "$R" '.[]|select(.rule_id == $r)|[.kind,.rule_id,.count]' "$T/body")"
  # ---- PATCH alert_on_hit false -> true takes effect ----
  chk "M13 PATCH B alert_on_hit true -> 200" 200 "$(pat "$B" '{"alert_on_hit":true}')"
  t0=$(date +%s%3N); n=0
  for k in $(seq 20); do req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "toggle $k" >/dev/null; sleep 0.25
    n=$(nal "webhook_id=$B&kind=hit"); [ "$n" -ge 1 ] && break; done
  x=$(( $(date +%s%3N) - t0 ))
  [ "$n" -ge 1 ] && [ "$x" -le 5000 ] && ok "M13 alert_on_hit false->true live in ${x} ms" || bad "M13 alert_on_hit toggle" "n=$n after ${x} ms"
  chk "M13 PATCH B alert_on_hit false -> 200" 200 "$(pat "$B" '{"alert_on_hit":false}')"; prop; sleep 0.5
  n=$(nal "webhook_id=$B&kind=hit"); req POST /hook/$BTOK -H 'Content-Type: text/plain' -d "after off" >/dev/null; sleep 1
  chk "M13 alert_on_hit true->false stops hit alerts" "$n" "$(nal "webhook_id=$B&kind=hit")"
  guard "hit/rule alert phase"

  # ---- D63 optional closure ----
  al "webhook_id=$H&kind=hit"; set -- $(jq -r '[.alerts[].id]|join(" ")' "$T/body")
  chk "M13 close {} -> 200" 200 "$(cl "$1" -H 'Content-Type: application/json' -d '{}')"
  chk "M13 close no body -> 200" 200 "$(cl "$2")"
  for x in '{"disposition":"maybe"}' '{"closed_by":""}' '{"ai_confidence":50}' '{"severity":"huge"}' '{"closed_at":1}' '{"evil":1}'; do
    chk "M13 close $x -> 400" 400 "$(cl "$3" -H 'Content-Type: application/json' -d "$x")"; done
  al "webhook_id=$H&kind=hit&status=closed"
  chk "M13 {} closure = analyst + closed_at only" '["closed_at","closed_by_kind"] analyst' "$(jq -r --arg i "$1" '.alerts[]|select(.id == $i)|.closure|"\(keys|tojson) \(.closed_by_kind)"' "$T/body")"
  chk "M13 bodyless closure = analyst" analyst "$(jq -r --arg i "$2" '.alerts[]|select(.id == $i)|.closure.closed_by_kind' "$T/body")"
  x=$(jq -cS --arg i "$1" '.alerts[]|select(.id == $i)' "$T/body")
  chk "M13 GET closed alert/{id} -> 200" 200 "$(req GET "/api/alerts/$1" "${CK[@]}")"
  chk "M13 GET closed alert/{id} = list item incl. closure" "$x closed analyst" "$(jq -cS . "$T/body") $(jq -r '"\(.status) \(.closure.closed_by_kind)"' "$T/body")"
  chk "M13 400s left 3 open" 3 "$(nal "webhook_id=$H&kind=hit")"
  # ---- bulk by webhooks; mutually exclusive ----
  chk "M13 bulk ids+webhooks -> 400" 400 "$(bcl "{\"ids\":[\"$3\"],\"webhooks\":[\"$H\"]}")"
  chk "M13 bulk rules+webhooks -> 400" 400 "$(bcl "{\"rules\":[\"$R\"],\"webhooks\":[\"$H\"]}")"
  chk "M13 bulk webhooks bad id -> 400" 400 "$(bcl '{"webhooks":["nothex"]}')"
  chk "M13 bulk webhooks [] -> 400" 400 "$(bcl '{"webhooks":[]}')"
  chk "M13 bulk webhooks bad closure -> 400" 400 "$(bcl "{\"webhooks\":[\"$H\"],\"closure\":{\"disposition\":\"maybe\"}}")"
  chk "M13 bulk exclusive 400s left 3 open" 3 "$(nal "webhook_id=$H&kind=hit")"
  chk "M13 bulk close {webhooks:[B]} skips B's rule alert" 200 "$(bcl "{\"webhooks\":[\"$B\"],\"closure\":$TST}")"
  chk "M13 rule alert still open after webhooks close" 1 "$(nal "rules=$R")"
  chk "M13 bulk close {webhooks:[H]} no closure -> 200" 200 "$(bcl "{\"webhooks\":[\"$H\"]}")"
  chk "M13 bulk webhooks counts 3" '{"closed":3}' "$(jq -c . "$T/body")"
  chk "M13 H has no open hit alerts" 0 "$(nal "webhook_id=$H&kind=hit")"
  req GET /api/alerts/groups "${CK[@]}" >/dev/null
  chk "M13 groups drop fully closed H" "" "$(jq -c --arg w "$H" '.[]|select(.webhook_id == $w)' "$T/body")"
  chk "M13 close rule alert via rules -> 200" 200 "$(bcl "{\"rules\":[\"$R\"],\"closure\":$TST}")"
  guard "closure phase"

  # ---- flood guard (alert_on_hit_max_per_sec per webhook, events always stored) ----
  chk "M13 create flood webhook -> 201" 201 "$(mk "{\"name\":\"$N-f\",\"description\":\"\",\"category\":\"endpoint\",\"alert_on_hit\":true}")"
  F=$(json_get id); FTOK=$(json_get token); prop
  LOG=deploy/run/collector.log; L0=$(wc -l < "$LOG" 2>/dev/null || echo 0)
  : > "$T/flood"; for k in $(seq 300); do [ "$k" -gt 1 ] && echo next >> "$T/flood"; printf 'insecure\nsilent\nmax-time = 20\nurl = "%s/hook/%s"\ndata = "flood %d"\nheader = "Content-Type: text/plain"\nrequest = "POST"\noutput = "/dev/null"\nwrite-out = "%%{http_code}\\n"\n' "$BASE" "$FTOK" "$k" >> "$T/flood"; done
  t0=$(date +%s%3N)
  curl -sk -m 20 --parallel --parallel-max 64 --parallel-immediate -K "$T/flood" > "$T/flood.out" 2>/dev/null
  x=$(( $(date +%s%3N) - t0 )); n=$(grep -c '^202$' "$T/flood.out")
  chk "M13 flood: 300 POSTs -> 300 x 202" 300 "$n"
  echo "INFO  M13 flood: 300 POSTs in ${x} ms" >&2
  [ "$x" -lt 1000 ] && ok "M13 flood sent in < 1 s (${x} ms)" || bad "M13 flood sent in < 1 s" "${x} ms (guard numbers below still valid)"
  for k in $(seq 20); do req GET "/api/events?webhook=$F&limit=500" "${CK[@]}" >/dev/null; i=$(jq '.events|length' "$T/body"); [ "$i" -ge 300 ] && break; sleep 0.25; done
  chk "M13 flood: 300 events stored" 300 "$i"
  sleep 1; a=$(nal "webhook_id=$F&kind=hit")
  echo "INFO  M13 flood: hit alerts=$a (limit $(sed -n 's/^alert_on_hit_max_per_sec=//p' "$CONF" | head -1)/s)" >&2
  [ "$a" -ge 50 ] && [ "$a" -le 300 ] && ok "M13 flood: hit alerts guarded ($a of 300)" || bad "M13 flood guard" "$a hit alerts of 300"
  guard "flood phase"
  if [ -r "$LOG" ]; then
    # logged every 30 s, so one burst may be split over two lines; wait (≤ 65 s) until they add up to 300 - alerts
    sup=0; for k in $(seq 65); do
      sup=$(( $(tail -n +"$((L0+1))" "$LOG" | sed -n "s/.*hit alerts suppressed: webhook ${F: -6}\.\.\. \([0-9]*\) in 30 s.*/\1/p" | paste -sd+ -) + 0 ))
      [ "$sup" -ge $((300 - a)) ] && break; sleep 1; done
    chk "M13 flood: logged suppressed + hit alerts = 300 events" 300 "$((sup + a))"
    tail -n +"$((L0+1))" "$LOG" | grep -q "$F\|$FTOK\|${FTOK:0:12}" && bad "M13 log leaks full id/token" "found" || ok "M13 log has only the 6-char id"
  else echo "SKIP  M13 collector log ($LOG unreadable)"; fi
  chk "M13 flood cleanup close -> 200" 200 "$(bcl "{\"webhooks\":[\"$F\"],\"closure\":$TST}")"
  chk "M13 flood closed all hit alerts" "{\"closed\":$a}" "$(jq -c . "$T/body")"
  chk "M13 delete rule -> 204" 204 "$(req DELETE /api/rules/$R "${CK[@]}" "${CSRF[@]}")"
  for x in "$H" "$B" "$F"; do chk "M13 delete webhook ${x:0:6} -> 204" 204 "$(req DELETE /api/webhooks/$x "${CK[@]}" "${CSRF[@]}")"; done
  guard "end of M13"
}
m13

# --- cleanup: close (disposition test) the open alerts left by the webhooks/rules this run created ---
for f in webhooks rules; do
  [ -s "$T/made_$f" ] || continue
  ids=$(sort -u "$T/made_$f" | head -256 | sed 's/.*/"&"/' | paste -sd, -)
  c=$(req POST /api/alerts/close "${CK[@]}" "${CSRF[@]}" -H 'Content-Type: application/json' -d "{\"$f\":[$ids],\"closure\":{\"disposition\":\"test\",\"reasoning\":\"e2e cleanup\"}}")
  echo "INFO  cleanup: closed leftover alerts of this run's $f: $c $(head -c 40 "$T/body")" >&2
done

# --- login throttle (LAST: locks this IP out for a few seconds) ---
BADK='{"key":"wrong-wrong-wrong-wrong-wrong-wrong-xx"}'; c=0; n=0
for i in 1 2 3 4 5 6 7 8 9 10; do n=$i
  c=$(req POST /api/login "${CSRF[@]}" -H 'Content-Type: application/json' -d "$BADK"); [ "$c" = 429 ] && break; done
chk "bad logins from one IP -> 429 (after $n tries)" 429 "$c"
[ "$n" -le 8 ] && ok "429 arrives within 8 attempts" || bad "429 within 8 attempts" "n=$n"
RA=$(grep -i '^retry-after:' "$T/hdr" | tr -d '\r' | sed 's/.*: *//')
case $RA in [1-9]*) ok "Retry-After header present ($RA)";; *) bad "Retry-After header" "got '$RA'";; esac
grep -q too_many_attempts "$T/body" && ok "429 body too_many_attempts" || bad "429 body" "$(head -c 60 "$T/body")"
sleep "${RA:-2}"; sleep 0.3
c=$(req POST /api/login "${CSRF[@]}" -H 'Content-Type: application/json' --data-binary @<(printf '{"key":"%s"}' "$KEY"))
chk "good login after lockout expires -> 204 (resets throttle)" 204 "$c"

if tests/no_browser_dialogs.sh >/dev/null; then ok "D40 no window.confirm/prompt/alert in web/*.js"; else bad "D40 browser dialog primitives in web/" "run tests/no_browser_dialogs.sh"; fi
echo "---- $pass passed, $fail failed"
[ $fail -eq 0 ]
