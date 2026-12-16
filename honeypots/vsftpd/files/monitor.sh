#!/usr/bin/env bash
# vsftpd 2.3.4 honeypot monitor. Runs on the Docker HOST as root, never inside the
# container (the attacker gets root in there and could kill it or read the webhook).
#
# Detector 1 (ps):   any process in the container that is not in the baseline.
# Detector 2 (wire): every command line sent to the backdoor shell on tcp/6200.
#
# Usage: monitor.sh            run both detectors
#        monitor.sh baseline   print the container's current command lines
set -uo pipefail

CONTAINER=${CONTAINER:-vsftpd-honeypot}
BRIDGE=${BRIDGE:-br-honeypot}
BASELINE=${BASELINE:-/etc/honeypot/baseline.txt}
LOG=${LOG:-/var/log/honeypot/events.jsonl}
WEBHOOK_URL=${WEBHOOK_URL:-}
INTERVAL=${INTERVAL:-0.2}
MAX_PER_MIN=${MAX_PER_MIN:-30}   # webhook cap per detector; the local log gets everything

win_start=0
win_count=0

alert() {  # alert <detector> <src_ip> <command>
    local body
    body=$(jq -cn --arg d "$1" --arg s "$2" --arg c "${3:0:2000}" \
        --arg h "$(hostname)" --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '{src_ip:$s, command:$c, detector:$d, host:$h, time:$t}') || return
    printf '%s\n' "$body" >>"$LOG"
    [[ -n $WEBHOOK_URL ]] || return 0
    if (( SECONDS - win_start >= 60 )); then win_start=$SECONDS; win_count=0; fi
    (( ++win_count <= MAX_PER_MIN )) || return 0
    # URL goes through -K so the webhook secret never shows in the process list
    printf '%s' "$body" | curl -sS -o /dev/null --fail --max-time 10 --retry 2 \
        -H 'Content-Type: application/json' --data-binary @- \
        -K <(printf 'url = "%s"\n' "$WEBHOOK_URL") &
}

init_pid() { docker inspect -f '{{.State.Pid}}' "$CONTAINER" 2>/dev/null; }

# "<pid> <args>" for every process in the container's PID namespace
container_ps() {
    local ns
    ns=$(stat -Lc %i "/proc/$1/ns/pid" 2>/dev/null) || return 1
    ps -eww -o pidns=,pid=,args= | awk -v ns="$ns" '$1==ns { sub(/^ *[0-9]+ +/, ""); print }'
}

backdoor_peers() {  # IPs with an established session to tcp/6200
    nsenter -t "$1" -n ss -Htn state established '( sport = :6200 )' 2>/dev/null |
        awk '{ sub(/:[0-9]+$/, "", $4); print $4 }' | sort -u | paste -sd, -
}

watch_ps() {
    local pid="" line args procs peers last_src=unknown
    declare -A seen=()
    while :; do
        if [[ -z $pid || $pid == 0 || ! -d /proc/$pid ]]; then
            pid=$(init_pid); seen=()
            if [[ -z $pid || $pid == 0 ]]; then sleep 2; continue; fi
        fi
        # snapshot processes BEFORE peers: a shell only exists once its peer has connected
        procs=$(container_ps "$pid")
        peers=$(backdoor_peers "$pid")
        [[ -n $peers ]] && last_src=$peers
        # drop the baseline (whole-line, fixed-string match against the args column)
        while read -r line; do
            [[ -n $line && -z ${seen[$line]:-} ]] || continue
            seen[$line]=1
            args=${line#* }
            alert ps "$last_src" "$args"
        done < <(printf '%s\n' "$procs" | awk -v f="$BASELINE" '
                    BEGIN { while ((getline l < f) > 0) base[l]=1 }
                    { a=$0; sub(/^[0-9]+ +/, "", a) } !(a in base)')
        sleep "$INTERVAL"
    done
}

watch_wire() {
    local src hex esc data line
    declare -A buf=()
    while IFS=$'\t' read -r src hex; do
        hex=${hex//[:,]/}
        [[ -n $src && $hex =~ ^[0-9a-fA-F]+$ ]] || continue
        esc=$(sed 's/../\\x&/g' <<<"$hex")
        printf -v data '%b' "$esc" 2>/dev/null
        buf[$src]+=$data
        # emit complete lines; keep a partial line until the rest arrives
        while [[ ${buf[$src]} == *$'\n'* ]]; do
            line=${buf[$src]%%$'\n'*}
            buf[$src]=${buf[$src]#*$'\n'}
            line=${line%$'\r'}
            [[ -n $line ]] && alert wire "$src" "$line"
        done
        if (( ${#buf[$src]} > 4096 )); then
            alert wire "$src" "${buf[$src]}"; buf[$src]=""
        fi
    done < <(tshark -l -n -i "$BRIDGE" -f 'tcp dst port 6200' \
                -Y 'tcp.len > 0 && !tcp.analysis.retransmission' \
                -T fields -e ip.src -e tcp.payload)
}

if [[ ${1:-} == baseline ]]; then
    pid=$(init_pid)
    [[ -n $pid && $pid != 0 ]] || { echo "container $CONTAINER is not running" >&2; exit 1; }
    container_ps "$pid" | sed 's/^[0-9]* *//' | sort | uniq -c
    exit 0
fi

[[ -r $BASELINE ]] || { echo "missing baseline $BASELINE" >&2; exit 1; }
mkdir -p "$(dirname "$LOG")"
watch_ps &
watch_wire &
wait -n            # if either detector dies, exit so systemd restarts both
kill 0
exit 1
