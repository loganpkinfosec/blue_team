#!/usr/bin/env bash
# End-to-end test for siemd. Run from the repo root: tests/e2e.sh
set -u
cd "$(dirname "$0")/.." || exit 2
CONF=deploy/siemd.conf
BASE=${SIEM_BASE:-https://127.0.0.1:8443}
T=$(mktemp -d); trap 'cleanup' EXIT
PID=""
cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null; rm -rf "$T"; }
KEY=$(sed -n 's/^admin_key=//p' "$CONF" | head -1)
MAXB=$(sed -n 's/^max_body=//p' "$CONF" | head -1); MAXB=${MAXB:-1048576}
[ -n "$KEY" ] || { echo "no admin_key in $CONF"; exit 2; }
HAVE_JQ=0; command -v jq >/dev/null && HAVE_JQ=1
pass=0; fail=0
ok()  { echo "PASS  $1"; pass=$((pass+1)); }
bad() { echo "FAIL  $1  ($2)"; fail=$((fail+1)); }
chk() { # name expected actual
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "want $2 got $3"; fi; }

listening() { (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null; }
if ! listening; then
  [ -x server/build/siemd ] || { echo "server/build/siemd missing"; exit 2; }
  server/build/siemd -c "$CONF" >"$T/server.log" 2>&1 & PID=$!
  for _ in $(seq 50); do listening && break; sleep 0.2; done
  listening || { echo "server failed to start"; tail -5 "$T/server.log"; exit 2; }
fi

# curl helpers: body -> $T/body, headers -> $T/hdr, prints status code
req() { # method path [curl args...]
  local m=$1 p=$2; shift 2
  curl -sk -m 10 -X "$m" -D "$T/hdr" -o "$T/body" -w '%{http_code}' "$@" "$BASE$p"; }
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
chk "delete -> 204" 204 "$(req DELETE /api/webhooks/$ID "${CK[@]}" "${CSRF[@]}")"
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
chk "delete cache-test webhook -> 204" 204 "$(req DELETE /api/webhooks/$ID2 "${CK[@]}" "${CSRF[@]}")"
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
  chk "create simple hex rule -> 201" 201 "$(rule "{\"name\":\"$N-hex\",\"mode\":\"simple\",\"pattern\":\"{ 41 41 ?? 11 42 }\"}")"; R1=$(json_get id)
  chk "create simple text rule -> 201" 201 "$(rule "{\"name\":\"$N-cmd\",\"mode\":\"simple\",\"pattern\":\"cmd.exe\"}")"; R2=$(json_get id)
  chk "bad hex rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"mode\":\"simple\",\"pattern\":\"{ 41 zz }\"}")"
  chk "nosql \$where rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"mode\":\"nosql\",\"pattern\":\"{\\\"\$where\\\":\\\"1\\\"}\"}")"
  printf 'AA\000\021B' > "$T/p_hex"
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
  case $a in *"$BID"*) bad "alert_on_hit=false hook not in default alerts" "found";; *) ok "alert_on_hit=false hook not in default alerts";; esac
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
  chk "hex rule without braces -> 201" 201 "$(rule "{\"name\":\"$N-hex\",\"mode\":\"hex\",\"pattern\":\"41 41 ?? 11 42\"}")"; RID=$(json_get id)
  chk "bad hex-mode rule -> 400" 400 "$(rule "{\"name\":\"$N-bad\",\"mode\":\"hex\",\"pattern\":\"41 zz\"}")"
  chk "all-wildcard hex rule -> 400" 400 "$(rule "{\"name\":\"$N-wild\",\"mode\":\"hex\",\"pattern\":\"?? ??\"}")"
  printf 'xxAA\000\021Byy' > "$T/p_hex4"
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

echo "---- $pass passed, $fail failed"
[ $fail -eq 0 ]
