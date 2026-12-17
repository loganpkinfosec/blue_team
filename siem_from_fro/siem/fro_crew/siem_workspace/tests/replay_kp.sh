#!/usr/bin/env bash
# tests/replay_kp.sh — replay the kp.c fixtures (tests/fixtures/linux_kp/*.jsonl) to a SIEM webhook over WebSocket,
# one text frame per line, in file order. M15-B live test helper: it needs a running siem-collector (crew must not
# start one). Bash + openssl only.
#
# usage: tests/replay_kp.sh [--dry-run] [--cafile FILE] [--delay SECONDS] [--files GLOB] URL
#   URL       wss://host[:port]/hook/<token>  or  ws://host[:port]/hook/<token>   (the token is never printed in full)
#   --dry-run parse everything, check every line, print what would be sent; open no connection
#   --cafile  CA bundle for wss (default deploy/certs/gaia.crt when it exists, else the system store)
#   --delay   pause between frames (default 0.02)
#   --files   fixture glob relative to the repo root (default tests/fixtures/linux_kp/*.jsonl)
# Exit 0 = all frames sent (or dry run OK), 1 = a check failed, 2 = usage.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

DRY=0 CAFILE="" DELAY=0.02 GLOB="tests/fixtures/linux_kp/*.jsonl" URL=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY=1 ;;
        --cafile) CAFILE=${2:?}; shift ;;
        --delay) DELAY=${2:?}; shift ;;
        --files) GLOB=${2:?}; shift ;;
        -h|--help) sed -n 2,12p "$0"; exit 0 ;;
        -*) echo "replay_kp: unknown option $1" >&2; exit 2 ;;
        *) [ -z "$URL" ] || { echo "replay_kp: one URL only" >&2; exit 2; }; URL=$1 ;;
    esac
    shift
done
[ -n "$URL" ] || { sed -n 5,11p "$0" >&2; exit 2; }
[[ "$DELAY" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "replay_kp: bad --delay" >&2; exit 2; }

# ---- URL: scheme://host[:port]/hook/<token>; host is a name or IPv4 (no userinfo, no query) ----
if [[ ! "$URL" =~ ^(wss?)://([A-Za-z0-9.-]+)(:([0-9]{1,5}))?(/hook/([A-Za-z0-9_-]{16,128}))$ ]]; then
    echo "replay_kp: URL must look like wss://host:port/hook/<token>" >&2; exit 2
fi
SCHEME=${BASH_REMATCH[1]} HOST=${BASH_REMATCH[2]} PORT=${BASH_REMATCH[4]} RPATH=${BASH_REMATCH[5]} TOKEN=${BASH_REMATCH[6]}
[ -n "$PORT" ] || { [ "$SCHEME" = wss ] && PORT=443 || PORT=80; }
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || { echo "replay_kp: bad port" >&2; exit 2; }
SHOWN="$SCHEME://$HOST:$PORT/hook/${TOKEN:0:6}..."
if [ "$SCHEME" = wss ] && [ -z "$CAFILE" ] && [ -f deploy/certs/gaia.crt ]; then CAFILE=deploy/certs/gaia.crt; fi

# ---- fixtures: every line one JSON object of 1..1000 bytes, printable (the frame is sent as-is) ----
shopt -s nullglob
# shellcheck disable=SC2206
FILES=( $GLOB )
[ ${#FILES[@]} -gt 0 ] || { echo "replay_kp: no fixture files match $GLOB" >&2; exit 1; }
NL=0 NB=0
for f in "${FILES[@]}"; do
    n=0
    while IFS= read -r l || [ -n "$l" ]; do
        n=$((n + 1))
        if [ ${#l} -lt 2 ] || [ ${#l} -gt 1000 ] || [ "${l:0:1}" != "{" ] || [ "${l: -1}" != "}" ] || [[ "$l" == *[[:cntrl:]]* ]]; then
            echo "replay_kp: $f line $n: not a single-line JSON object of 2..1000 bytes" >&2; exit 1
        fi
        NB=$((NB + ${#l}))
    done <"$f"
    NL=$((NL + n))
    [ $DRY = 1 ] && printf '  %-40s %3d lines\n' "$f" "$n"
done
echo "replay_kp: $NL frames ($NB payload bytes) from ${#FILES[@]} files -> $SHOWN"

frame() {   # one masked text frame; mask key 00000000 (RFC 6455 5.3: any key; zero leaves the payload as is)
    local n=${#1}
    if [ "$n" -le 125 ]; then printf "\\x81\\x$(printf %02x $((0x80 | n)))\\x00\\x00\\x00\\x00"
    else printf "\\x81\\xfe\\x$(printf %02x $((n >> 8)))\\x$(printf %02x $((n & 255)))\\x00\\x00\\x00\\x00"; fi
    printf '%s' "$1"
}
stream() {
    local key; key=$(openssl rand -base64 16)
    printf 'GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n' \
        "$RPATH" "$HOST" "$key"
    sleep 1
    for f in "${FILES[@]}"; do
        while IFS= read -r l || [ -n "$l" ]; do frame "$l"; sleep "$DELAY"; done <"$f"
    done
    sleep 1
    printf '\x88\x82\x00\x00\x00\x00\x03\xe8'   # close 1000
    sleep 1
}

if [ $DRY = 1 ]; then
    echo "replay_kp: dry run, handshake would be: GET /hook/${TOKEN:0:6}... HTTP/1.1 Host: $HOST (${CAFILE:-system CAs})"
    # Build every frame into /dev/null to exercise the framing code.
    for f in "${FILES[@]}"; do while IFS= read -r l || [ -n "$l" ]; do frame "$l" >/dev/null; done <"$f"; done
    echo "replay_kp: dry run OK"
    exit 0
fi

OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
if [ "$SCHEME" = wss ]; then
    CA=(); [ -n "$CAFILE" ] && CA=(-CAfile "$CAFILE")
    stream | openssl s_client -quiet -verify_return_error -connect "$HOST:$PORT" -servername "$HOST" "${CA[@]}" >"$OUT" 2>/dev/null || true
else
    exec 3<>"/dev/tcp/$HOST/$PORT" || { echo "replay_kp: cannot connect to $HOST:$PORT" >&2; exit 1; }
    cat <&3 >"$OUT" &
    RD=$!
    stream >&3
    exec 3>&-
    kill "$RD" 2>/dev/null || true
fi
STATUS=$(head -n1 "$OUT" | tr -d '\r')
if [[ "$STATUS" == "HTTP/1.1 101"* ]]; then
    echo "replay_kp: upgraded ($STATUS); sent $NL frames"
    exit 0
fi
echo "replay_kp: handshake failed: ${STATUS:-no response}" >&2
exit 1
