#!/usr/bin/env bash
# gen.sh — regenerate the linux_kp fixtures (deterministic). Run: bash tests/fixtures/linux_kp/gen.sh
# Lines follow kp.c's output format (/home/user/behemoth/linux_edr/src/kp.c, read only) with fake but well-formed
# values: each uuid is 256 hex chars derived from a label, so the same process gets the same uuid in every file.
# The "host" field is what a sender sharing one webhook adds; legacy lines (03_legacy_nohost.jsonl) have none.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

U() { local h; h=$(printf '%s' "$1" | sha256sum | cut -c1-64); printf '%s%s%s%s' "$h" "$h" "$h" "$h"; }
T0=1765900800000000000      # wall clock, ns (kp.c: ktime_get_real_ns)
ts() { echo $((T0 + $1)); }  # $1 = offset in ns

# node depth pid tgid ppid label uid user euid auid comm exe   (user/exe "-" = absent/null)
node() {
    local user="" exe="null"
    [ "$7" != "-" ] && user=",\"user\":\"$7\""
    [ "${11}" != "-" ] && exe="\"${11}\""
    printf '{"depth":%s,"pid":%s,"tgid":%s,"ppid":%s,"uuid":"%s","uid":%s%s,"euid":%s,"auid":%s,"comm":"%s","exe":%s,"proc":{"match":true}}' \
        "$1" "$2" "$3" "$4" "$(U "$5")" "$6" "$user" "$8" "$9" "${10}" "$exe"
}
HOSTF=""   # ',"host":"x"' or empty, appended to every line of the current host
emit() {   # $1 = file, $2 = line without the closing brace
    local l="$2$HOSTF}"
    if [ ${#l} -gt 1000 ]; then echo "gen.sh: line over 1000 bytes (${#l}) in $1: ${l:0:80}" >&2; exit 1; fi
    printf '%s\n' "$l" >>"$1"
}
hdr() { printf '{"event":"execve","seq":%s,"part":%s' "$1" "$2"; }
# tree lines: one node per part; the last one carries the summary. $1 file $2 seq $3 first part, then nodes...
tree() {
    local f=$1 seq=$2 part=$3; shift 3
    local n=$# i=0
    for nd in "$@"; do
        i=$((i + 1))
        if [ $i -lt $n ]; then emit "$f" "$(hdr "$seq" "$part"),\"tree\":[$nd]"
        else emit "$f" "$(hdr "$seq" "$part"),\"tree\":[$nd],\"nodes\":$n,\"root_reached\":true,\"proc_match\":true"; fi
        part=$((part + 1))
    done
}
started() {  # file seq part label pid exe argv_match latency
    emit "$1" "$(hdr "$2" "$3"),\"uuid\":\"$(U "$4")\",\"started\":true,\"latency_ns\":$8,\"pid\":$5,\"argv_match\":$7,\"exe\":\"$6\""
}

rm -f ./*.jsonl

# ---------- 01: host web-01, systemd -> sshd -> bash -> children ----------
F=01_host_a_tree.jsonl; HOSTF=',"host":"web-01"'
SYSD=$(node 3 1 1 0 a:systemd 0 root 0 null systemd /usr/lib/systemd/systemd)
SSHD=$(node 2 812 812 1 a:sshd 0 root 0 null sshd /usr/sbin/sshd)
BASH=$(node 1 2201 2201 812 a:bash 1000 alice 1000 1000 bash /usr/bin/bash)
# seq 101: ls -la /tmp
emit $F "$(hdr 101 0),\"ts_ns\":$(ts 1000000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U a:ls)\",\"filename\":\"/usr/bin/ls\",\"argv_i\":0,\"argv\":[\"ls\",\"-la\",\"/tmp\"],\"argv_count\":3,\"argv_bytes\":12,\"argv_status\":\"complete\""
tree $F 101 1 "$(node 0 2301 2301 2201 a:ls 1000 alice 1000 1000 bash /usr/bin/bash)" \
    "$BASH" "$SSHD" "$SYSD"
started $F 101 5 a:ls 2301 /usr/bin/ls true 412000
# seq 102: curl with a long header split over three lines (part 1 is argv only, mid-element at both ends)
LONG=$(printf 'X-Trace: %01800d' 0 | tr 0 a)          # 1809 bytes; cut over parts 0..2
P0=${LONG:0:500}; P1=${LONG:500:820}; P2=${LONG:1320}
emit $F "$(hdr 102 0),\"ts_ns\":$(ts 2000000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U a:curl)\",\"filename\":\"/usr/bin/curl\",\"argv_i\":0,\"argv\":[\"curl\",\"-s\",\"-H\",\"$P0\"]"
emit $F "$(hdr 102 1),\"argv_i\":3,\"argv\":[\"$P1\"]"
emit $F "$(hdr 102 2),\"argv_i\":3,\"argv\":[\"$P2\",\"https://example.com/api/v1/status\"],\"argv_count\":5,\"argv_bytes\":$((5 + 3 + 3 + ${#LONG} + 1 + 34)),\"argv_status\":\"complete\""
tree $F 102 3 "$(node 0 2302 2302 2201 a:curl 1000 alice 1000 1000 bash /usr/bin/bash)" "$BASH" "$SSHD" "$SYSD"
started $F 102 7 a:curl 2302 /usr/bin/curl true 388000

# ---------- 04: special execs on web-01 ----------
F=04_special.jsonl
# seq 103: execveat(dirfd, "", AT_EMPTY_PATH); started false (timeout), then started_late
emit $F "$(hdr 103 0),\"ts_ns\":$(ts 3000000000),\"syscall\":\"execveat\",\"abi\":\"x64\",\"uuid\":\"$(U a:tool)\",\"dirfd\":3,\"dirfd_path\":\"/opt/tools/bin/scan\",\"flags\":4096,\"flag_names\":[\"AT_EMPTY_PATH\"],\"filename\":\"\",\"argv_i\":0,\"argv\":[\"scan\",\"--quick\"],\"argv_count\":2,\"argv_bytes\":13,\"argv_status\":\"complete\""
tree $F 103 1 "$(node 0 2303 2303 2201 a:tool 1000 alice 1000 1000 bash /usr/bin/bash)" "$BASH" "$SSHD" "$SYSD"
emit $F "$(hdr 103 5),\"uuid\":\"$(U a:tool)\",\"started\":false,\"reason\":\"timeout\",\"waited_ns\":1000000"
emit $F "$(hdr 103 6),\"uuid\":\"$(U a:tool)\",\"started_late\":true,\"latency_ns\":7300000,\"pid\":2303,\"argv_match\":true,\"exe\":\"/opt/tools/bin/scan\""
# seq 104: a #! script: the kernel's argv differs (exec_argv), argv_match false
emit $F "$(hdr 104 0),\"ts_ns\":$(ts 4000000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U a:py)\",\"filename\":\"./report.py\",\"argv_i\":0,\"argv\":[\"./report.py\",\"--daily\"],\"argv_count\":2,\"argv_bytes\":20,\"argv_status\":\"complete\""
tree $F 104 1 "$(node 0 2304 2304 2201 a:py 1000 alice 1000 1000 bash /usr/bin/bash)" "$BASH" "$SSHD" "$SYSD"
emit $F "$(hdr 104 5),\"uuid\":\"$(U a:py)\",\"exec_argv_i\":0,\"exec_argv\":[\"/usr/bin/python3\",\"./report.py\",\"--daily\"],\"exec_argv_count\":3,\"exec_argv_bytes\":37,\"exec_argv_status\":\"complete\""
started $F 104 6 a:py 2304 /usr/bin/python3.11 false 655000
# seq 105: usermode helper (kernel_execve of modprobe): no syscall, kernel argv only, tree after the exec
emit $F "$(hdr 105 0),\"ts_ns\":$(ts 5000000000),\"syscall\":null,\"abi\":null,\"uuid\":\"$(U a:modprobe)\",\"filename\":\"/sbin/modprobe\",\"exec_argv_i\":0,\"exec_argv\":[\"/sbin/modprobe\",\"-q\",\"--\",\"net-pf-38\"],\"exec_argv_count\":4,\"exec_argv_bytes\":36,\"exec_argv_status\":\"complete\""
tree $F 105 1 "$(node 0 2399 2399 2 a:modprobe 0 root 0 null modprobe /usr/bin/kmod)" \
    "$(node 1 2 2 0 a:kthreadd 0 root 0 null kthreadd -)"
started $F 105 3 a:modprobe 2399 /usr/bin/kmod null null

# ---------- 05: activity of the processes above (same uuids) ----------
F=05_activity.jsonl
emit $F "{\"event\":\"read\",\"ts_ns\":$(ts 2001000000),\"pid\":2302,\"tgid\":2302,\"uuid\":\"$(U a:curl)\",\"fd\":3,\"count\":4096,\"path\":\"/etc/ssl/certs/ca-certificates.crt\""
emit $F "{\"event\":\"send\",\"ts_ns\":$(ts 2002000000),\"tgid\":2302,\"uuid\":\"$(U a:curl)\",\"type\":\"tcp\",\"dst\":\"93.184.216.34\",\"size\":517,\"data_hex\":\"1603010200010001fc0303\""
emit $F "{\"event\":\"send\",\"ts_ns\":$(ts 2002500000),\"tgid\":2302,\"uuid\":\"$(U a:curl)\",\"type\":\"udp\",\"dst\":\"10.0.0.53\",\"size\":45,\"data_hex\":\"1a2b01000001000000000000\""
emit $F "{\"event\":\"write\",\"ts_ns\":$(ts 2003000000),\"pid\":2302,\"tgid\":2302,\"uuid\":\"$(U a:curl)\",\"fd\":1,\"count\":15,\"path\":null,\"data_hex\":\"7b22737461747573223a226f6b227d\""
emit $F "{\"event\":\"write\",\"ts_ns\":$(ts 2003100000),\"pid\":2302,\"tgid\":2302,\"uuid\":\"$(U a:curl)\",\"fd\":2,\"count\":0,\"path\":\"/dev/pts/0\",\"data_hex\":null"
emit $F "{\"event\":\"mmap\",\"ts_ns\":$(ts 4001000000),\"abi\":\"x64\",\"syscall\":\"mmap\",\"pid\":2304,\"tgid\":2304,\"ppid\":2201,\"uuid\":\"$(U a:py)\",\"uid\":1000,\"user\":\"alice\",\"euid\":1000,\"auid\":1000,\"comm\":\"python3\",\"addr\":\"0x7f3a1c000000\",\"len\":3874816,\"prot\":5,\"prot_names\":[\"PROT_READ\",\"PROT_EXEC\"],\"flags\":2066,\"flag_names\":[\"MAP_PRIVATE\",\"MAP_DENYWRITE\"],\"fd\":3,\"off\":0,\"path\":\"/usr/lib/x86_64-linux-gnu/libpython3.11.so.1.0\",\"exe\":\"/usr/bin/python3.11\""
emit $F "{\"event\":\"mmap\",\"ts_ns\":$(ts 4001500000),\"abi\":\"x64\",\"syscall\":\"mmap\",\"pid\":2304,\"tgid\":2304,\"ppid\":2201,\"uuid\":\"$(U a:py)\",\"uid\":1000,\"user\":\"alice\",\"euid\":1000,\"auid\":1000,\"comm\":\"python3\",\"addr\":null,\"len\":null,\"prot\":null,\"prot_names\":null,\"flags\":null,\"flag_names\":null,\"fd\":null,\"off\":null,\"path\":null,\"exe\":null"
emit $F "{\"event\":\"io_uring_setup\",\"ts_ns\":$(ts 4002000000),\"abi\":\"x64\",\"pid\":2304,\"tgid\":2304,\"ppid\":2201,\"uuid\":\"$(U a:py)\",\"uid\":1000,\"euid\":1000,\"comm\":\"python3\",\"exe\":\"/usr/bin/python3.11\",\"parent_comm\":\"bash\",\"ns\":{\"pid\":4026531836,\"user\":4026531837,\"net\":4026531840},\"entries\":256,\"req_flags\":0,\"ret\":5,\"ring\":{\"sq_entries\":256,\"cq_entries\":512,\"features\":16383},\"missed\":0"
emit $F "{\"event\":\"read\",\"ts_ns\":$(ts 4003000000),\"pid\":2304,\"tgid\":2304,\"uuid\":\"$(U a:py)\",\"fd\":0,\"count\":8192,\"path\":null"

# ---------- 06: seq reset on web-01 (module reloaded): seq 101 again, 20 minutes later ----------
F=06_seq_reset.jsonl
emit $F "$(hdr 101 0),\"ts_ns\":$(ts 1201000000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U a:id)\",\"filename\":\"/usr/bin/id\",\"argv_i\":0,\"argv\":[\"id\"],\"argv_count\":1,\"argv_bytes\":3,\"argv_status\":\"complete\""
tree $F 101 1 "$(node 0 3101 3101 2201 a:id 1000 alice 1000 1000 bash /usr/bin/bash)" "$BASH" "$SSHD" "$SYSD"
started $F 101 5 a:id 3101 /usr/bin/id true 301000

# ---------- 02: host db-01 on the same webhook; same seq numbers as web-01 ----------
F=02_host_b.jsonl; HOSTF=',"host":"db-01"'
emit $F "$(hdr 101 0),\"ts_ns\":$(ts 1500000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U b:psql)\",\"filename\":\"/usr/bin/psql\",\"argv_i\":0,\"argv\":[\"psql\",\"-U\",\"app\",\"-c\",\"select 1\"],\"argv_count\":5,\"argv_bytes\":27,\"argv_status\":\"complete\""
tree $F 101 1 "$(node 0 4401 4401 4300 b:psql 1001 bob 1001 1001 bash /usr/bin/bash)" \
    "$(node 1 4300 4300 990 b:bash 1001 bob 1001 1001 bash /usr/bin/bash)" \
    "$(node 2 990 990 1 b:sshd 0 root 0 null sshd /usr/sbin/sshd)" \
    "$(node 3 1 1 0 b:systemd 0 root 0 null systemd /usr/lib/systemd/systemd)"
started $F 101 5 b:psql 4401 /usr/bin/psql true 501000
emit $F "{\"event\":\"send\",\"ts_ns\":$(ts 1502000000),\"tgid\":4401,\"uuid\":\"$(U b:psql)\",\"type\":\"tcp\",\"dst\":\"127.0.0.1\",\"size\":41,\"data_hex\":\"0000002900030000\""

# ---------- 03: a legacy sender with no host field: systemd -> cron -> sh -c ----------
F=03_legacy_nohost.jsonl; HOSTF=""
emit $F "$(hdr 7 0),\"ts_ns\":$(ts 6000000000),\"syscall\":\"execve\",\"abi\":\"x64\",\"uuid\":\"$(U c:sh)\",\"filename\":\"/bin/sh\",\"argv_i\":0,\"argv\":[\"/bin/sh\",\"-c\",\"run-parts /etc/cron.hourly\"],\"argv_count\":3,\"argv_bytes\":37,\"argv_status\":\"complete\""
tree $F 7 1 "$(node 0 5120 5120 640 c:sh 0 root 0 null cron /usr/sbin/cron)" \
    "$(node 1 640 640 1 c:cron 0 root 0 null cron /usr/sbin/cron)" \
    "$(node 2 1 1 0 c:systemd 0 root 0 null systemd /usr/lib/systemd/systemd)"
started $F 7 4 c:sh 5120 /usr/bin/dash true 210000
# an ia32 exec whose result is unknown (record not kept)
emit $F "$(hdr 8 0),\"ts_ns\":$(ts 6100000000),\"syscall\":\"execve\",\"abi\":\"ia32\",\"uuid\":\"$(U c:old)\",\"filename\":\"/opt/legacy/bin/report\",\"argv_i\":0,\"argv\":[\"report\"],\"argv_count\":1,\"argv_bytes\":7,\"argv_status\":\"complete\""
tree $F 8 1 "$(node 0 5121 5121 640 c:old 0 root 0 null cron /usr/sbin/cron)" \
    "$(node 1 640 640 1 c:cron 0 root 0 null cron /usr/sbin/cron)" \
    "$(node 2 1 1 0 c:systemd 0 root 0 null systemd /usr/lib/systemd/systemd)"
emit $F "$(hdr 8 4),\"uuid\":\"$(U c:old)\",\"started\":null,\"reason\":\"no_memory\""

wc -l ./*.jsonl | tail -1
