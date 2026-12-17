#!/usr/bin/env python3
"""make test-loss: writes a pcap of known traffic and the ground truth for every flow in it.  (written by Claude)

    gen_traffic.py OUT.pcap OUT.json [--flows N] [--concurrency K] [--alerts A] [--seed S]

The mix is roughly what a mirror port sees: 60% HTTP (scanned by the IDS's rules),
25% HTTPS (skips the scan, goes to the https worker), 10% DNS, 5% ping. K flows are
open at once and their packets interleave. --alerts puts the EICAR string, which
yararules.txt has a rule for, in A evenly spaced HTTP responses, so the IDS alerts A times.

Every TCP flow opens with a full handshake and closes with FIN from both sides, so
tcp_track.c should report each one as closed_fin with exactly the packet and byte
counts in the truth file. Addresses: clients 10.0.x.y, servers 10.128.x.y, so
inject.c can make loop i's flows new ones by adding i to the second octet.
"""
import argparse
import json
import random
import struct
import sys
from array import array

ETH = bytes.fromhex('020000000002' '020000000001' '0800')  # dst MAC isn't the capture interface's: the kernel's IP stack drops it at once
EICAR = rb'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
HTML = (b'<html><head><title>status</title></head><body><div class="row"><p>The quick brown fox jumps over the '
        b'lazy dog. Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor.</p></div>\n') * 40
SYN, ACK, FIN, PSH = 0x02, 0x10, 0x01, 0x08


def csum(b):
    if len(b) & 1:
        b += b'\0'
    s = sum(array('H', b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    s = ~s & 0xFFFF
    return ((s & 0xFF) << 8 | s >> 8) if sys.byteorder == 'little' else s  # summed in host order: back to network order


def ip_frame(src, dst, proto, l4):
    hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), random.getrandbits(16), 0x4000, 64, proto, 0, src, dst)
    return ETH + hdr[:10] + struct.pack('!H', csum(hdr)) + hdr[12:] + l4


def tcp(src, sp, dst, dp, seq, ack, flags, payload=b''):
    h = struct.pack('!HHIIBBHHH', sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack('!BBH', 0, 6, 20 + len(payload))
    h = h[:16] + struct.pack('!H', csum(pseudo + h + payload)) + h[18:]
    return ip_frame(src, dst, 6, h + payload)


def udp(src, sp, dst, dp, payload):
    h = struct.pack('!HHHH', sp, dp, 8 + len(payload), 0)
    pseudo = src + dst + struct.pack('!BBH', 0, 17, 8 + len(payload))
    c = csum(pseudo + h + payload) or 0xFFFF
    return ip_frame(src, dst, 17, h[:6] + struct.pack('!H', c) + payload)


def icmp_echo(src, dst, typ, ident, seq):
    body = struct.pack('!BBHHH', typ, 0, 0, ident, seq) + b'abcdefghijklmnopqrstuvwabcdefghi'
    return ip_frame(src, dst, 1, body[:2] + struct.pack('!H', csum(body)) + body[4:])


def client_hello(name):
    sni = struct.pack('!HHHBH', 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    exts = sni + bytes.fromhex('000b000403000102' '000a00080006001d00170018')
    body = b'\x03\x03' + random.randbytes(32) + b'\x00' + bytes.fromhex('0006c02bc02f009c') + b'\x01\x00'
    body += struct.pack('!H', len(exts)) + exts
    hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


def tcp_flow(c, cp, s, sp, request, segments):
    """Packets of one connection in order, and its truth (orig = client)."""
    cs, ss = random.getrandbits(32), random.getrandbits(32)
    pk = [tcp(c, cp, s, sp, cs, 0, SYN), tcp(s, sp, c, cp, ss, cs + 1, SYN | ACK), tcp(c, cp, s, sp, cs + 1, ss + 1, ACK)]
    cs, ss = cs + 1, ss + 1
    pk.append(tcp(c, cp, s, sp, cs, ss, PSH | ACK, request))
    cs += len(request)
    for seg in segments:
        pk.append(tcp(s, sp, c, cp, ss, cs, PSH | ACK, seg))
        ss += len(seg)
    pk += [tcp(c, cp, s, sp, cs, ss, ACK), tcp(c, cp, s, sp, cs, ss, FIN | ACK),
           tcp(s, sp, c, cp, ss, cs + 1, FIN | ACK), tcp(c, cp, s, sp, cs + 1, ss + 1, ACK)]
    truth = {'c_pkts': 6, 's_pkts': 2 + len(segments), 'c_bytes': len(request), 's_bytes': sum(map(len, segments))}
    return pk, truth


def ip4(a, b, c, d):
    return bytes((a, b, c, d))


def make_flow(f, alert, rnd_block):
    client = ip4(10, 0, f // 250 % 256, f % 250 + 1)
    server = ip4(10, 128, f % 64, f % 200 + 1)
    cport = 1024 + (f * 7919) % 60000
    kind = f % 20
    if kind < 12:  # HTTP: the IDS scans these against the rules
        req = b'GET /page/%d HTTP/1.1\r\nHost: site%d.example\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n' % (f, f % 97)
        segs = []
        for _ in range(random.randint(1, 4)):
            n = random.randint(1000, 1448)
            o = random.randrange(len(HTML) - n)
            segs.append(HTML[o:o + n])
        if alert:
            segs[0] = segs[0][:200] + EICAR + segs[0][200 + len(EICAR):]
        pk, t = tcp_flow(client, cport, server, 80, req, segs)
        kind = 'http'
    elif kind < 17:  # HTTPS: skips the scan, the https worker reads the SNI
        segs = []
        for _ in range(random.randint(1, 4)):
            n = random.randint(1000, 1448)
            o = random.randrange(len(rnd_block) - n)
            segs.append(rnd_block[o:o + n])
        pk, t = tcp_flow(client, cport, server, 443, client_hello(b'host%d.example.com' % f), segs)
        kind = 'https'
    elif kind < 19:
        q = random.randbytes(2) + bytes.fromhex('01000001000000000000') + b'\x04site\x07example\x03com\x00\x00\x01\x00\x01'
        return [udp(client, cport, server, 53, q), udp(server, 53, client, cport, q + random.randbytes(48))], 'dns', None, None
    else:
        return [icmp_echo(client, server, 8, f & 0xFFFF, 1), icmp_echo(server, client, 0, f & 0xFFFF, 1)], 'icmp', None, None
    key = f'{".".join(map(str, client))}:{cport}>{".".join(map(str, server))}:{80 if kind == "http" else 443}'
    return pk, kind, key, t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pcap')
    ap.add_argument('truth')
    ap.add_argument('--flows', type=int, default=20000)
    ap.add_argument('--concurrency', type=int, default=2000)
    ap.add_argument('--alerts', type=int, default=0)
    ap.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()
    random.seed(a.seed)
    rnd_block = random.randbytes(1 << 16)
    http_flows = [f for f in range(a.flows) if f % 20 < 12]
    alert_flows = set(http_flows[i * len(http_flows) // a.alerts] for i in range(a.alerts)) if a.alerts else set()

    flows, kinds, frames = {}, {}, 0
    pending, active = iter(range(a.flows)), []
    out = open(a.pcap, 'wb')
    out.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # pcap, Ethernet
    ts = 1_700_000_000.0

    def start_one():
        f = next(pending, None)
        if f is None:
            return False
        pk, kind, key, t = make_flow(f, f in alert_flows, rnd_block)
        kinds[kind] = kinds.get(kind, 0) + 1
        if key:
            flows[key] = t | {'kind': kind, 'alert': f in alert_flows}
        active.append([pk, 0])
        return True

    while len(active) < a.concurrency and start_one():
        pass
    while active:
        i = random.randrange(len(active))
        fl = active[i]
        fr = fl[0][fl[1]]
        ts += 0.00001
        out.write(struct.pack('<IIII', int(ts), int(ts % 1 * 1e6), len(fr), len(fr)) + fr)
        frames += 1
        fl[1] += 1
        if fl[1] == len(fl[0]):
            active[i] = active[-1]
            active.pop()
            start_one()
    out.close()
    json.dump({'frames': frames, 'tcp_frames': sum(t['c_pkts'] + t['s_pkts'] for t in flows.values()),
               'icmp_frames': kinds.get('icmp', 0) * 2, 'kinds': kinds, 'alerts': len(alert_flows), 'flows': flows},
              open(a.truth, 'w'))
    print(f'{a.pcap}: {frames} frames, {len(flows)} TCP flows, {kinds}, {len(alert_flows)} alerts', file=sys.stderr)


if __name__ == '__main__':
    main()
