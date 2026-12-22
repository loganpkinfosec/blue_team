#!/usr/bin/env python3
# test_tcp_terminations.py - replay every Leviathan tcp_terminations scenario through tcp_track.c and print
# what the tracker reported for each, next to the label. Run from ~/behemoth/network_telemetry:   (written by Claude)
#   python3 -I src/test_tcp_terminations.py [dataset_dir]
import csv, glob, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/Leviathan/datasets/tcp_terminations")
BIN = os.path.join(HERE, "..", "build", "test_tcp_terminations")
os.makedirs(os.path.dirname(BIN), exist_ok=True)

subprocess.run(["gcc", "-O0", "-g", "-std=gnu11", "-Wall", "-Wextra", "-fsanitize=address,undefined",
                "-o", BIN, os.path.join(HERE, "test_tcp_terminations.c")], check=True)

labels = {int(r["scenario_id"]): r for r in csv.DictReader(open(os.path.join(DATASET, "labels.csv")))}
for pcap in sorted(glob.glob(os.path.join(DATASET, "per_scenario", "*.pcap"))):
    name = os.path.basename(pcap)[:-5]
    label = labels[int(name[:2])]
    run = subprocess.run([BIN, pcap], capture_output=True, text=True)
    out = []
    for line in run.stdout.splitlines():
        msg = json.loads(line)
        for r in msg.get("connections", []):
            flags = [k for k in ("resumed", "rst_spoofed", "rst_ttl_mismatch", "invalid_flags") if r.get(k)]
            out.append(f"{r['outcome']} h={r['history']} m={r['midstream']} pkts={r['source_packets']}/{r['dest_packets']}"
                       + f" t0={r['time_started'] % 100000}"
                       + "".join(f" +{k}" for k in flags))
        for s in msg.get("scan_summaries", []):
            counts = {k: v for k, v in s.items() if isinstance(v, int) and v and k not in ("window_start", "distinct_dst_ports", "distinct_dst_ips")}
            if counts:
                out.append(f"summary {s['src']} {counts}")
    err = run.stderr.strip()
    print(f"{name:40s} [{label['termination_signal']} by {label['terminated_by']}] -> "
          + (" | ".join(out) if out else "NOTHING") + (f"  STDERR: {err[:120]}" if err else ""))
