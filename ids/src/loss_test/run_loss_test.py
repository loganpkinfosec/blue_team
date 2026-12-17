#!/usr/bin/env python3
"""make test-loss: finds where packets and flows are lost, by replaying known traffic through the real programs.  (written by Claude)

    run_loss_test.py [--out DIR] [--only NAME,...] [--forward-delay S]

It re-runs itself inside a new user + network namespace (unshare -rn), so it needs no
root and nothing in it can reach the real network: not the real rulesrv, not Rapid7.
In there it builds:

    inj0 --veth--> eth0  <- the program captures here, as on a mirror port
    lo: 3.91.194.13       <- rulesrv.py's own handler (rules, alerts, WebSockets), so both programs run unmodified

rulesrv.post_req (the forward to Rapid7) is replaced by a sleep of --forward-delay.
Two programs are tested: the injestor (network_telemtry_injestor.c), which has the TCP
tracker, in the rate and restart scenarios, and ids.c, which has the rules, in the alert
and refresh ones (packets only: it reports no flows). Each scenario starts a fresh copy,
waits until it's capturing, replays a pcap from gen_traffic.py with inject.c at a fixed
rate, waits for every flow to be reported, and compares what came out with the truth:
where each lost packet went (veth/backlog, socket buffer, worker queue), what happened to
each tracked connection (exact, degraded, missing), and, for the injestor, how many of its
per-packet "flows" records arrived. sensor_stats.c splits the kernel drops by the stall
that caused them.
Results: DIR/results.json and the table on stdout.
"""
import argparse
import json
import os
import pty
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
IDS_DIR = os.path.dirname(os.path.dirname(HERE))
SERVER_IP = '3.91.194.13'  # RULESET_PROVIDER_IP in ids.c: inside the namespace it's an address on lo
DRAIN = 17                 # tcp_track.c: CLOSED lingers 10 s, then a batch waits up to 5 s
CLEAN, ALERTS = 'clean', 'alerts'

INJESTOR, IDS, IDS_REFRESH = 'injestor_losstest', 'ids_losstest', 'ids_losstest_refresh'

SCENARIOS = [  # name, pcap, binary, pps, seconds of traffic, extra
    ('rate_20k', CLEAN, INJESTOR, 20000, 8, {}),
    ('rate_50k', CLEAN, INJESTOR, 50000, 8, {}),
    ('rate_100k', CLEAN, INJESTOR, 100000, 8, {}),
    ('rate_200k', CLEAN, INJESTOR, 200000, 8, {}),
    ('rate_400k', CLEAN, INJESTOR, 400000, 8, {}),
    ('server_restart_50k', CLEAN, INJESTOR, 50000, 16, {'restart_at': 6}),
    ('ids_alerts_50k', ALERTS, IDS, 50000, 8, {}),
    ('ids_alerts_50k_forward', ALERTS, IDS, 50000, 8, {'forward': True}),
    ('ids_refresh_50k', CLEAN, IDS_REFRESH, 50000, 20, {}),
]


def in_namespace():
    if os.environ.get('LOSS_TEST_NS') == '1':
        return
    env = dict(os.environ, LOSS_TEST_NS='1')
    os.execvpe('unshare', ['unshare', '-rn', '--', sys.executable, '-I', os.path.abspath(__file__), *sys.argv[1:]], env)


def sh(*cmd):
    subprocess.run(cmd, check=True)


def setup_network():
    if os.path.exists('/sys/class/net/eth0') and 'eth0' in open('/proc/net/dev').read():
        sys.exit('eth0 already exists here: this must run in a fresh network namespace')
    for p in ('/proc/sys/net/ipv6/conf/all/disable_ipv6', '/proc/sys/net/ipv6/conf/default/disable_ipv6'):
        try:
            open(p, 'w').write('1')  # no router solicitations or MLD on eth0: only the injected frames
        except OSError:
            pass
    sh('ip', 'link', 'set', 'lo', 'up')
    sh('ip', 'addr', 'add', SERVER_IP + '/32', 'dev', 'lo')
    sh('ip', 'link', 'add', 'eth0', 'type', 'veth', 'peer', 'name', 'inj0')
    sh('ip', 'link', 'set', 'eth0', 'up')
    sh('ip', 'link', 'set', 'inj0', 'up')


def read_dev():
    """/proc/net/dev for this namespace: {iface: {rx_packets, rx_dropped, tx_packets, tx_dropped}}"""
    out = {}
    for line in open('/proc/net/dev').read().splitlines()[2:]:
        name, v = line.split(':', 1)
        v = list(map(int, v.split()))
        out[name.strip()] = {'rx_packets': v[1], 'rx_dropped': v[3], 'tx_packets': v[9], 'tx_dropped': v[11]}
    return out


def thread_cpu_s(pid):
    """CPU seconds (user + system) of the IDS's main thread: the capture loop, recvfrom included."""
    f = open(f'/proc/{pid}/task/{pid}/stat').read().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf('SC_CLK_TCK')


def read_steal():
    """(steal, total) jiffies from /proc/stat: CPU time the hypervisor gave to someone else."""
    v = list(map(int, open('/proc/stat').readline().split()[1:]))
    return v[7], sum(v[:8])


def read_softnet():
    return sum(int(l.split()[1], 16) for l in open('/proc/net/softnet_stat'))


# ---- the server: rulesrv.py's own handler, with the Rapid7 forward replaced and every WebSocket message kept ----
sys.path.insert(0, os.path.join(IDS_DIR, 'src', 'server'))
import rulesrv  # noqa: E402
import rulesrv_websocket  # noqa: E402

MSGS = []              # (monotonic time, parsed JSON) of every WebSocket message but the injestor's flows, cleared per scenario
PACKET_RECORDS = [0]   # records in the injestor's {"flows":[...]} messages: one per TCP, UDP or ICMP packet it captured
FORWARD_DELAY = [0.0]  # seconds rulesrv.post_req takes: the Rapid7 round trip
CONNS = set()
_read = rulesrv_websocket.read_message
_serve = rulesrv.serve_websocket


def read_message(r, w):
    m = _read(r, w)
    if m is not None and m.startswith(b'{"flows":['):
        PACKET_RECORDS[0] += m.count(b'{"src":"')  # json_builder() starts every record with src
    elif m is not None:
        try:
            MSGS.append((time.monotonic(), json.loads(m)))
        except ValueError:
            pass
    return m


def serve_websocket(h):
    CONNS.add(h.connection)
    try:
        return _serve(h)
    finally:
        CONNS.discard(h.connection)


rulesrv_websocket.read_message = read_message
rulesrv.serve_websocket = serve_websocket
rulesrv.post_req = lambda uri, data: time.sleep(FORWARD_DELAY[0])
rulesrv.H.log_message = lambda self, *a: None  # one line per request on stderr: noise in the report


class Server:
    def start(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('cert.pem', 'key.pem')
        self.srv = ThreadingHTTPServer((SERVER_IP, 443), rulesrv.H)
        self.srv.daemon_threads = True
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def kill(self):
        """A restart: stop listening and cut every open connection, as a killed process would."""
        self.srv.shutdown()
        self.srv.server_close()
        for c in list(CONNS):
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def stats_after(t):
    for when, m in reversed(MSGS):
        if when >= t and 'sensor_stats' in m:
            return m['sensor_stats']
    return None


def wait_ready(p, t0, needs_rules, timeout=90):
    """Capturing: the injestor as soon as it sends stats, ids.c once its first rule fetch is done (rule_refresh.count >= 1)."""
    while time.monotonic() - t0 < timeout:
        if p.poll() is not None:
            raise RuntimeError(f'{p.args[0]} exited with {p.returncode}')
        s = stats_after(t0)
        if s and (not needs_rules or s['stalls']['rule_refresh']['count'] >= 1):
            return s
        time.sleep(0.2)
    raise RuntimeError('no stats, or the first rule fetch never finished')


def start_ids(binary, log_path, tty):
    log = open(log_path, 'wb')
    if not tty:
        return subprocess.Popen([os.path.join(IDS_DIR, binary)], stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    master, slave = pty.openpty()  # stdout is a terminal: line buffered, one write() per printed line, as when run by hand
    p = subprocess.Popen([os.path.join(IDS_DIR, binary)], stdout=slave, stderr=slave, stdin=subprocess.DEVNULL)
    os.close(slave)

    def drain():
        while True:
            try:
                b = os.read(master, 65536)
            except OSError:
                return
            if not b:
                return
            log.write(b)
    threading.Thread(target=drain, daemon=True).start()
    return p


def flows_outcome(truth, loops):
    """Every expected TCP flow: exact (closed_fin, every packet and byte), degraded (reported, but wrong), or missing."""
    recs = {}
    for _, m in MSGS:
        for r in m.get('connections', []):
            if r['outcome'] != 'active':
                recs[(r['src'], r['src_port'], r['dst_ip'], r['dst_port'])] = r
    exact = degraded = missing = 0
    outcomes = {}
    for key, t in truth['flows'].items():
        c, s = key.split('>')
        cip, cport = c.split(':')
        sip, sport = s.split(':')
        for loop in range(loops):
            ci = cip.split('.')
            si = sip.split('.')
            ci[1] = str(int(ci[1]) + loop)
            si[1] = str(int(si[1]) + loop)
            k = ('.'.join(ci), int(cport), '.'.join(si), int(sport))
            r = recs.pop(k, None) or recs.pop((k[2], k[3], k[0], k[1]), None)
            if r is None:
                missing += 1
                continue
            outcomes[r['outcome']] = outcomes.get(r['outcome'], 0) + 1
            if (r['outcome'] == 'closed_fin' and r['src'] == k[0] and r['source_packets'] == t['c_pkts'] and r['dest_packets'] == t['s_pkts']
                    and r['source_bytes'] == t['c_bytes'] and r['dest_bytes'] == t['s_bytes']):
                exact += 1
            else:
                degraded += 1
    return {'expected': len(truth['flows']) * loops, 'exact': exact, 'degraded': degraded, 'missing': missing,
            'extra_records': len(recs), 'outcomes': outcomes}


def get(s, path):
    for p in path.split('.'):
        s = s[p]
    return s


def run(name, pcap_kind, binary, pps, seconds, extra, pcaps, truths, work, server_box):
    MSGS.clear()
    PACKET_RECORDS[0] = 0
    FORWARD_DELAY[0] = ARGS.forward_delay if extra.get('forward') else 0.0
    truth = truths[pcap_kind]
    loops = max(1, min(127, round(pps * seconds / truth['frames'])))
    t0 = time.monotonic()
    p = start_ids(binary, os.path.join(work, f'{name}.ids.log'), extra.get('tty', False))
    try:
        s0 = wait_ready(p, t0, binary != INJESTOR)
        records0 = PACKET_RECORDS[0]
        dev0, soft0, ready = read_dev(), read_softnet(), time.monotonic()
        cpu0, steal0 = thread_cpu_s(p.pid), read_steal()
        inj = subprocess.Popen([os.path.join(IDS_DIR, 'loss_inject'), 'inj0', pcaps[pcap_kind], str(pps), str(loops)],
                               stdout=subprocess.PIPE, text=True)
        if 'restart_at' in extra:
            time.sleep(extra['restart_at'])
            server_box[0].kill()
            time.sleep(1)  # down for a second, then back: a systemctl restart
            server_box[0] = Server().start()
        injected = json.loads(inj.communicate()[0])
        time.sleep(DRAIN)
        t_end = time.monotonic()
        while (s1 := stats_after(t_end)) is None:
            if time.monotonic() - t_end > 10:
                raise RuntimeError('no stats after the drain')
            time.sleep(0.2)
        dev1, soft1 = read_dev(), read_softnet()
        cpu1, steal1 = thread_cpu_s(p.pid), read_steal()
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait()

    d = lambda path: get(s1, path) - get(s0, path)  # noqa: E731
    wall = t_end - ready
    kdrops = d('kernel.drops')
    res = {
        'name': name, 'pcap': pcap_kind, 'target_pps': pps, 'loops': loops, 'injected': injected,
        'forward_delay_s': FORWARD_DELAY[0],
        'veth_dropped': (dev1['inj0']['tx_dropped'] - dev0['inj0']['tx_dropped']) + (dev1['eth0']['rx_dropped'] - dev0['eth0']['rx_dropped']),
        'softnet_dropped': soft1 - soft0,
        'kernel_packets': d('kernel.packets'), 'kernel_drops': kdrops,
        'capture_frames': d('capture.frames'),
        'busy_pct': round(100 * d('capture.busy_ns') / 1e9 / wall, 1),
        'capture_cpu_pct_while_injecting': round(100 * (cpu1 - cpu0) / injected['seconds'], 1),  # cpu1 is after the drain, when the thread is idle
        'steal_pct': round(100 * (steal1[0] - steal0[0]) / max(1, steal1[1] - steal0[1]), 2),
        'rcvbuf': s1['kernel']['rcvbuf'],
        'scan_us_per_packet': round(d('capture.scan_ns') / 1000 / max(1, d('capture.scanned')), 2),
        'stalls': {k: {f: d(f'stalls.{k}.{f}') for f in ('count', 'total_ms', 'kernel_drops')} | {'max_ms': s1['stalls'][k]['max_ms']}
                   for k in ('alert_post', 'rule_refresh', 'flow_send')},
        'other_kernel_drops': d('stalls.other_kernel_drops'),
        'queues': {q: {f: d(f'queues.{q}.{f}') for f in ('posted', 'dropped_full', 'dropped_nomem', 'dropped_no_thread')} | {'high_water': s1['queues'][q]['high_water']}
                   for q in s1['queues']},
        'expected_alerts': truth['alerts'] * loops,
    }
    if 'tracker' in s1:  # only the injestor tracks connections
        res['tracker'] = {f: d(f'tracker.{f}') for f in ('packets', 'icmp', 'records', 'evicted', 'evicted_half_open', 'send_failures', 'records_lost')}
        res['expected_tracker_packets'] = (truth['tcp_frames'] + truth['icmp_frames']) * loops
        res['flows'] = flows_outcome(truth, loops)
        res['flows']['lost_pct'] = round(100 * (res['flows']['missing'] + res['flows']['degraded']) / res['flows']['expected'], 2)
    if binary == INJESTOR:  # every frame in the pcap is TCP, UDP or ICMP: each should become one record (less a last batch under 25)
        res['packet_records'] = PACKET_RECORDS[0] - records0
        res['packet_records_pct'] = round(100 * res['packet_records'] / injected['frames'], 2)
    res['frames_lost_pct'] = round(100 * (injected['frames'] - (res['kernel_packets'] - kdrops)) / injected['frames'], 2)
    return res


def table(results):
    """Kernel drops split by stall; then the tracker's connections (injestor only) and its per-packet records."""
    hdr = (f'{"scenario":<23} {"pps":>7} {"frames":>9} {"veth":>5} {"kernel":>8} {"alert":>7} {"refresh":>7} {"flowsend":>8} {"other":>8} {"queue":>6} '
           f'{"cpu%":>5} {"conns":>7} {"exact":>7} {"degr":>6} {"miss":>7} {"rec_lost":>8} {"lost%":>6} {"pkt_rec%":>8}')
    lines = [hdr, '-' * len(hdr)]
    for r in results:
        q = sum(v['dropped_full'] + v['dropped_nomem'] for v in r['queues'].values())
        st = r['stalls']
        f = r.get('flows')
        conns = (f'{f["expected"]:>7} {f["exact"]:>7} {f["degraded"]:>6} {f["missing"]:>7} {r["tracker"]["records_lost"]:>8} {f["lost_pct"]:>6}'
                 if f else f'{"-":>7} {"-":>7} {"-":>6} {"-":>7} {"-":>8} {"-":>6}')
        lines.append(f'{r["name"]:<23} {r["injected"]["pps"]:>7.0f} {r["injected"]["frames"]:>9} {r["veth_dropped"] + r["softnet_dropped"]:>5} '
                     f'{r["kernel_drops"]:>8} {st["alert_post"]["kernel_drops"]:>7} {st["rule_refresh"]["kernel_drops"]:>7} {st["flow_send"]["kernel_drops"]:>8} '
                     f'{r["other_kernel_drops"]:>8} {q:>6} {r["capture_cpu_pct_while_injecting"]:>5} {conns} {r.get("packet_records_pct", "-"):>8}')
    return '\n'.join(lines)


def main():
    in_namespace()
    out = sys.stdout
    os.makedirs(ARGS.out, exist_ok=True)
    work = os.path.abspath(ARGS.out)
    setup_network()
    pcaps, truths = {}, {}
    for kind, alerts in ((CLEAN, 0), (ALERTS, 4)):
        pcaps[kind], tj = os.path.join(work, f'{kind}.pcap'), os.path.join(work, f'{kind}.json')
        if not (os.path.exists(pcaps[kind]) and os.path.exists(tj)):
            sh(sys.executable, '-I', os.path.join(HERE, 'gen_traffic.py'), pcaps[kind], tj, '--flows', '10000', '--concurrency', '1000', '--alerts', str(alerts))
        truths[kind] = json.load(open(tj))
    os.chdir(work)  # the IDS reads cert.pem here, rulesrv.py reads cert.pem, key.pem and yararules.txt here
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=loss-test',
                    '-addext', f'subjectAltName=IP:{SERVER_IP}', '-keyout', 'key.pem', '-out', 'cert.pem'], check=True, capture_output=True)
    if not os.path.exists('yararules.txt'):
        shutil.copy(os.path.join(IDS_DIR, 'yararules.txt'), 'yararules.txt')
    sys.stdout = open('server.log', 'w', buffering=1)  # rulesrv prints every message it gets; keep it out of the report
    server_box = [Server().start()]

    only = set(ARGS.only.split(',')) if ARGS.only else None
    results = []
    for sc in [sc for sc in SCENARIOS for _ in range(ARGS.repeat)]:
        if only and sc[0] not in only:
            continue
        print(f'loss test: {sc[0]} ...', file=sys.stderr, flush=True)
        try:
            results.append(run(*sc, pcaps, truths, work, server_box))
        except Exception as e:
            print(f'loss test: {sc[0]} failed: {e}', file=sys.stderr, flush=True)
            continue
        json.dump(results, open(os.path.join(work, 'results.json'), 'w'), indent=1)
    print(table(results), file=out)
    print(f'\nraw results: {os.path.join(work, "results.json")}', file=out)


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='loss_results')
    ap.add_argument('--only', help='comma-separated scenario names')
    ap.add_argument('--repeat', type=int, default=1, help='run each scenario this many times')
    ap.add_argument('--forward-delay', type=float, default=0.3, help='seconds the Rapid7 forward takes in the *_forward scenarios')
    ARGS = ap.parse_args()
    main()
