#!/bin/bash
# M5-A4 regression: T=<dir with cookie jar> search_consistency.sh <search json>; 100 calls page 1 + cursor page, expects one distinct signature each
T=${T:?set T to a dir holding a logged-in cookie jar (jar)}; B=$1
PORT=$(sed -n "s/^[[:space:]]*listen_port[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" deploy/siemd.conf 2>/dev/null | head -1); PORT=${PORT:-9443}   # siemd listen_port (D67: nginx is :8080)
U=https://gaia:$PORT/api/search
s() { curl -sk -b $T/jar -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' --data-binary "$1" $U | jq -c '[.total, (.events|length), .events[0]._id, (.histogram.counts//[]|add), .next_cursor!=null, .error]'; }
c=$(curl -sk -b $T/jar -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' --data-binary "$B" $U | jq -r .next_cursor)
B2=$(jq -c --arg c "$c" '. + {cursor:$c}' <<<"$B")
p1=$(for i in $(seq 100); do s "$B"; done | sort | uniq -c | tr '\n' ' ')
p2=$(for i in $(seq 100); do s "$B2"; done | sort | uniq -c | tr '\n' ' ')
echo "P1: $p1| CUR: $p2"
