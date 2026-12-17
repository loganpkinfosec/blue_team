#!/usr/bin/env python3
"""make test-ship: kp_ship (built to read ./kmsg) against a stand-in for the SIEM's wss://<host>/hook/<token>.  (written by Claude)

The stand-in answers each message as the SIEM's collector does (PLAN.md D41-D43): one text frame back per
message, in order. ./kmsg is a link to a packet-mode pipe, so each record this script writes is one read()
for kp_ship, as /dev/kmsg gives them. No root, no kp.ko, nothing leaves 127.0.0.1.

usage: python3 -I src/test_kp_ship.py build/kp_ship_test
"""
import base64
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

SHIP = os.path.abspath(sys.argv[1])
TOKEN = 'T0kEnSeCrEt_' + 'x' * 30   # must never show in kp_ship's log
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
ACCEPTED = '{"status":"accepted","id":"%024x"}'
DB_DOWN = '{"error":"db_unavailable","message":"database unavailable"}'
BOOT_ID = open('/proc/sys/kernel/random/boot_id').read().strip()
HOST = os.uname().nodename
UUID = 'ab' * 128
failed = []


def check(ok, what, detail=''):
    print(('ok    ' if ok else 'FAIL  ') + what + ('' if ok or not detail else f'\n      {detail}'))
    if not ok:
        failed.append(what)


def make_cert(d):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=test',
                    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', f'{d}/key.pem', '-out', f'{d}/cert.pem'],
                   check=True, capture_output=True)


def kmsg_escape(text):
    """What the kernel does to a record's text on its way out of /dev/kmsg (printk.c, msg_add_ext_text)."""
    return ''.join(c if ' ' <= c < '\x7f' and c != '\\' else '\\x%02x' % ord(c) for c in text)


def record(seq, text, prio=6, dict_lines=''):
    return f'{prio},{seq},{seq * 1000},-;{kmsg_escape(text)}\n{dict_lines}'.encode()


def line(event, **kw):
    """A kp.c-shaped line: "event", then "host", then the rest."""
    return f'{{"event":"{event}","host":{json.dumps(HOST)}' + ''.join(f',"{k}":{json.dumps(v)}' for k, v in kw.items()) + '}'


def send_line(ts, tgid):
    return line('send', ts_ns=ts, tgid=tgid, uuid=UUID, type='tcp', dst='10.1.2.3:443', size=517, data_hex='16030100')


def recv_exact(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


def read_frame(s):
    h = recv_exact(s, 2)
    if not h[0] & 0x80 or h[0] & 0x70 or not h[1] & 0x80:
        raise AssertionError(f'client frame {h.hex()}: wants FIN, no RSV, masked (RFC 6455 5.1)')
    n = h[1] & 0x7F
    if n == 126:
        n = struct.unpack('!H', recv_exact(s, 2))[0]
    elif n == 127:
        n = struct.unpack('!Q', recv_exact(s, 8))[0]
    mask = recv_exact(s, 4)
    return h[0] & 0x0F, bytes(b ^ mask[i & 3] for i, b in enumerate(recv_exact(s, n)))


def frame(op, data):
    n = len(data)  # server frames are not masked
    return bytes([0x80 | op]) + (bytes([n]) if n < 126 else b'\x7e' + struct.pack('!H', n)) + data


class Siem:
    def __init__(self, certdir):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(f'{certdir}/cert.pem', f'{certdir}/key.pem')
        self.lsock = socket.create_server(('127.0.0.1', 0))
        self.port = self.lsock.getsockname()[1]
        self.cond = threading.Condition()
        self.got, self.pongs, self.closes, self.errors = [], [], [], []
        self.conns = 0          # connections that got through TLS
        self.refuse = set()     # connection numbers answered 404
        self.drop = {}          # connection number -> its message number to hang up on, unanswered
        self.db_down = {}       # connection number -> its message number answered with the 503 body
        self.ping = set()       # connection numbers pinged right after the upgrade
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c, _ = self.lsock.accept()
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # as the SIEM's net.c and nginx do
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, raw):
        try:
            s = self.ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):  # the client didn't trust us
            raw.close()
            return
        with self.cond:
            self.conns += 1
            n = self.conns
        try:
            self.session(s, n)
        except (EOFError, OSError):
            pass
        except Exception as e:  # noqa: BLE001 - reported by the main thread
            with self.cond:
                self.errors.append(repr(e))
        finally:
            s.close()

    def session(self, s, n):
        req = b''
        while not req.endswith(b'\r\n\r\n'):
            req += recv_exact(s, 1)
        head = req.decode().split('\r\n')
        hdr = {k.strip().lower(): v.strip() for k, v in (h.split(':', 1) for h in head[1:] if h)}
        if n in self.refuse or head[0] != f'GET /hook/{TOKEN} HTTP/1.1':
            s.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        assert hdr['host'] == f'127.0.0.1:{self.port}', hdr
        assert hdr['upgrade'].lower() == 'websocket' and hdr['sec-websocket-version'] == '13', hdr
        assert len(base64.b64decode(hdr['sec-websocket-key'])) == 16, hdr
        acc = base64.b64encode(hashlib.sha1(hdr['sec-websocket-key'].encode() + GUID).digest()).decode()
        s.sendall(f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  f'Sec-WebSocket-Accept: {acc}\r\n\r\n'.encode())
        if n in self.ping:
            s.sendall(frame(9, b'hi'))
        k, out = 0, []
        while True:
            if out and not s.pending() and not select.select([s], [], [], 0)[0]:
                s.sendall(b''.join(out))  # as the SIEM's epoll loop does: the answers to what came in, in one write
                out = []
            op, data = read_frame(s)
            if op == 1:
                k += 1
                with self.cond:
                    self.got.append(data.decode())
                    self.cond.notify_all()
                if self.drop.get(n) == k:
                    s.sendall(b''.join(out))
                    time.sleep(0.3)  # time for kp_ship to read the answers so far; then hang up mid-stream
                    return
                body = DB_DOWN if self.db_down.get(n) == k else ACCEPTED % len(self.got)
                out.append(frame(1, body.encode()))
            elif op == 9:
                out.append(frame(10, data))
            elif op == 10:
                with self.cond:
                    self.pongs.append(data)
                    self.cond.notify_all()
            elif op == 8:
                with self.cond:
                    self.closes.append(struct.unpack('!H', data[:2])[0] if len(data) >= 2 else None)
                    self.cond.notify_all()
                s.sendall(b''.join(out) + frame(8, data[:2]))
                return
            else:
                raise AssertionError(f'opcode {op}')

    def wait(self, pred, timeout=10):
        with self.cond:
            return self.cond.wait_for(pred, timeout)


class Ship:
    """kp_ship_test in its own directory, reading ./kmsg: the read end of a packet-mode pipe we write records into."""

    def __init__(self, uri, ca, cwd=None, env=None):
        self.dir = cwd or tempfile.mkdtemp(dir=WORK)
        r, self.w = os.pipe2(os.O_DIRECT)
        link = os.path.join(self.dir, 'kmsg')
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(f'/proc/self/fd/{r}', link)  # the same fd number in the child: pass_fds keeps it
        e = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'WEBHOOK_URI': uri}
        if ca:
            e['WEBHOOK_CA'] = ca
        e.update(env or {})
        self.log = open(os.path.join(self.dir, 'stderr.log'), 'w+')
        self.p = subprocess.Popen([SHIP], cwd=self.dir, env=e, pass_fds=(r,), stdin=subprocess.DEVNULL,
                                  stdout=self.log, stderr=self.log)
        os.close(r)
        self.pid = self.p.pid

    def feed(self, *records):
        for rec in records:
            assert len(rec) <= 4096, 'bigger than PIPE_BUF: not one packet'
            os.write(self.w, rec)

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        return self.end()

    def eof(self):
        os.close(self.w)
        self.w = None
        return self.end()

    def end(self):
        try:
            rc = self.p.wait(20)
        except subprocess.TimeoutExpired:
            self.p.kill()
            rc = 'hung'
        if self.w is not None:
            os.close(self.w)
            self.w = None
        self.log.seek(0)
        self.err = self.log.read()
        LOGS.append(self.err)
        return rc

    def state(self):
        try:
            return open(os.path.join(self.dir, 'kp_ship.state')).read()
        except FileNotFoundError:
            return None


WORK = tempfile.mkdtemp(prefix='test_kp_ship.')
LOGS = []
try:
    good, other = os.path.join(WORK, 'good'), os.path.join(WORK, 'other')
    os.mkdir(good)
    os.mkdir(other)
    make_cert(good)
    make_cert(other)  # same IP, another key: kp_ship must not trust a server that has it
    srv = Siem(good)
    uri = f'wss://127.0.0.1:{srv.port}/hook/{TOKEN}'
    ca = f'{good}/cert.pem'

    # 1. which lines go, /dev/kmsg's escaping undone, a gap, a ping, SIGTERM, SHIP_STATE
    srv.ping.add(srv.conns + 1)
    sh = Ship(uri, ca)
    execve = line('execve', seq=1, part=0, ts_ns=1, filename='/tmp/a"b\\c\x01dé', argv=['sh', '-c', 'echo "hi" \\'])
    other_send = send_line(3, 77)
    mmap = line('mmap', ts_ns=5, abi='x64', syscall='mmap', pid=5, tgid=5, ppid=1, uuid=UUID)
    too_long = f'{{"event":"error","host":{json.dumps(HOST)},"error":"line too long"}}'
    sh.feed(record(10, execve),
            record(11, 'usb 1-1: new high-speed USB device number 2 using xhci_hcd', dict_lines=' SUBSYSTEM=usb\n DEVICE=c189:1\n'),
            record(12, other_send, prio=14),   # facility user: a process wrote it to /dev/kmsg, kp.ko didn't
            record(13, send_line(2, sh.pid)),  # kp_ship's own TLS write
            record(14, other_send),
            record(15, line('read', ts_ns=4, pid=sh.pid + 1, tgid=sh.pid, uuid=UUID, fd=3, count=8192, path='/dev/kmsg')),
            record(20, mmap),                  # 16..19: overwritten before kp_ship read them
            record(21, '{"event":"x","a":"\n"}'),  # a raw control byte: never kp.c's
            record(22, too_long, prio=4))
    srv.wait(lambda: len(srv.got) >= 5)
    got = srv.got[:]
    check(got[:2] == [execve, other_send] and got[3:] == [mmap, too_long],
          'kp lines sent byte for byte, in order; not dmesg chatter, forged user lines, its own send/read, control bytes')
    lost = json.loads(got[2]) if len(got) > 2 else {}
    check(lost.get('event') == 'error' and lost.get('host') == HOST and lost.get('error') == 'lines lost'
          and lost.get('lost') == 4 and list(lost)[:2] == ['event', 'host'], 'a gap of 4 records is reported as "lines lost"', got[2:3])
    check(srv.wait(lambda: b'hi' in srv.pongs), 'a ping is answered with a pong, same payload')
    check(sh.stop() == 0, 'SIGTERM: exits 0')
    check(srv.wait(lambda: 1000 in srv.closes), 'SIGTERM: sends a close frame, status 1000')
    check(sh.state() == f'{BOOT_ID} 23\n', 'SHIP_STATE names the next record, with the boot id', repr(sh.state()))

    # 2. a restart carries on from SHIP_STATE
    n0 = len(srv.got)
    sh = Ship(uri, ca, cwd=sh.dir)
    a, b, c = send_line(23, 77), send_line(24, 77), send_line(30, 77)
    sh.feed(*(record(s, other_send) for s in range(10, 23)), record(23, a), record(24, b), record(30, c))
    srv.wait(lambda: len(srv.got) >= n0 + 4)
    new = srv.got[n0:]
    check(len(new) == 4 and new[:2] == [a, b] and json.loads(new[2]).get('lost') == 5 and new[3] == c,
          'restart: records before the saved one are skipped, a later gap is counted from it', new)
    check(sh.eof() == 0, 'the source ending: last answers, close, exit 0')
    check(sh.state() == f'{BOOT_ID} 31\n', 'SHIP_STATE after the restart', repr(sh.state()))

    # 3. a connection that dies mid-stream: what wasn't answered goes again on the next
    L = [send_line(100 + i, 77) for i in range(5)]
    srv.drop[srv.conns + 1] = 2
    n0, c0 = len(srv.got), srv.conns
    sh = Ship(uri, ca)
    sh.feed(*(record(100 + i, x) for i, x in enumerate(L)))
    srv.wait(lambda: len(srv.got) >= n0 + 6)
    time.sleep(0.3)
    check(srv.got[n0:] == [L[0], L[1], L[1], L[2], L[3], L[4]] and srv.conns == c0 + 2,
          'dropped connection: the answered line is not sent again, every unanswered one is, in order', srv.got[n0:])
    check(sh.stop() == 0, 'exits 0')

    # 4. "database unavailable": sent again on a new connection
    srv.db_down[srv.conns + 1] = 1
    n0 = len(srv.got)
    sh = Ship(uri, ca)
    sh.feed(record(200, L[0]))
    srv.wait(lambda: len(srv.got) >= n0 + 2)
    time.sleep(0.3)
    check(srv.got[n0:] == [L[0], L[0]], 'a 503 answer: the line is sent again after a reconnect')
    sh.stop()
    check('database is unavailable' in sh.err, '... and logged')

    # 5. a 404 (a wrong token, or a webhook that takes POSTs only) is logged and tried again
    srv.refuse.add(srv.conns + 1)
    n0 = len(srv.got)
    sh = Ship(uri, ca)
    sh.feed(record(300, L[0]))
    check(srv.wait(lambda: len(srv.got) >= n0 + 1), 'after a 404, connects again and sends')
    sh.stop()
    check('HTTP/1.1 404 Not Found' in sh.err and 'transport websocket' in sh.err, '... the 404 is logged with a hint')

    # 6. a server whose cert doesn't chain to WEBHOOK_CA gets nothing
    n0 = len(srv.got)
    sh = Ship(uri, f'{other}/cert.pem')
    sh.feed(record(400, L[0]))
    time.sleep(2.5)
    check(len(srv.got) == n0, 'untrusted cert: nothing sent')
    sh.stop()
    check('certificate' in sh.err, '... and the reason is logged', sh.err)

    # 7. 3000 lines near kp.c's 1000-byte cap: the window, the queue's flushes, nothing lost or doubled
    big = [line('write', ts_ns=i, pid=9, tgid=9, uuid=UUID, fd=1, count=4096, path='/var/log/' + 'p' * 556,
                data_hex='00' * 32) for i in range(3000)]
    n0 = len(srv.got)
    t0 = time.time()
    sh = Ship(uri, ca)
    sh.feed(*(record(1000 + i, x) for i, x in enumerate(big)))
    srv.wait(lambda: len(srv.got) >= n0 + 3000, timeout=60)
    check(srv.got[n0:] == big, f'3000 lines of {len(big[0])}..{len(big[-1])} bytes, in order, once each ({time.time() - t0:.1f} s)')
    check(max(map(len, big)) <= 1000, "... none over kp.c's 1000-byte cap")
    check(sh.stop() == 0, 'exits 0')
    check(sh.state() == f'{BOOT_ID} 4000\n', 'SHIP_STATE after the 3000')

    # 8. WEBHOOK_URI
    for bad in (None, '', 'ws://127.0.0.1/hook/x', f'https://127.0.0.1/hook/{TOKEN}', f'wss://user@127.0.0.1/hook/{TOKEN}',
                'wss://127.0.0.1:99999/x', 'wss://127.0.0.1/a b'):
        e = {'PATH': os.environ.get('PATH', '/usr/bin:/bin')}
        if bad is not None:
            e['WEBHOOK_URI'] = bad
        p = subprocess.run([SHIP], env=e, cwd=WORK, capture_output=True, text=True, timeout=10)
        LOGS.append(p.stderr)
        check(p.returncode == 2 and 'WEBHOOK_URI' in p.stderr, f'WEBHOOK_URI={bad!r} is refused')

    check(not any(TOKEN in log for log in LOGS), 'the token is never in kp_ship\'s log')
    check(not any('Sanitizer' in log or 'runtime error' in log for log in LOGS), 'no ASan/UBSan reports')
    check(not srv.errors, 'the stand-in SIEM saw only well-formed WebSocket traffic', srv.errors)
finally:
    shutil.rmtree(WORK, ignore_errors=True)

if failed:
    print(f'test-ship: {len(failed)} FAILED')
    sys.exit(1)
print('test-ship: all passed')
