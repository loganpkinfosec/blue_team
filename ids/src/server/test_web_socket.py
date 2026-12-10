#!/usr/bin/env python3
"""make test-ws: runs test_web_socket (web_socket.c) against rulesrv.py's own handler on 127.0.0.1.  (written by Claude)"""
import io
import os
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer

import rulesrv

PORT = 18443  # must match -DWEB_SOCKET_PORT in the Makefile's test-ws
CLIENT = os.path.abspath('test_web_socket')  # make test-ws builds it in ids/, where it runs this


def make_cert(d):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=test',
                    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', f'{d}/key.pem', '-out', f'{d}/cert.pem'],
                   check=True, capture_output=True)


def client(cwd, host, uri, msg):
    """Exit code of the C client run in cwd (it trusts cwd/cert.pem)."""
    p = subprocess.run([CLIENT, host, uri, msg], cwd=cwd, capture_output=True, text=True, timeout=10)
    assert 'Sanitizer' not in p.stderr, p.stderr
    return p.returncode


with tempfile.TemporaryDirectory() as good, tempfile.TemporaryDirectory() as other:
    make_cert(good)
    make_cert(other)  # same IP, different key: the client must not trust the server with it
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f'{good}/cert.pem', f'{good}/key.pem')
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), rulesrv.H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    small, big = '{"sni": "us-east-1.signin.aws"}', '{"sni": "' + 'a' * 300 + '"}'
    printed = io.StringIO()
    with redirect_stdout(printed):
        assert client(good, '127.0.0.1', '/ids/websocket', small) == 0, 'short message'
        assert client(good, '127.0.0.1', '/ids/websocket', big) == 0, 'message with a 16-bit length'
        assert client(good, '127.0.0.1', '/nope', small) == 1, 'path not in WS_PATHS is refused'
        assert client(other, '127.0.0.1', '/ids/websocket', small) == 1, 'untrusted cert is refused'
        assert client(good, 'localhost', '/ids/websocket', small) == 1, 'cert that does not name the host is refused'
        for _ in range(50):  # server threads print after the client has gone
            if 'a' * 300 in printed.getvalue():
                break
            time.sleep(0.1)
    srv.shutdown()

    out = printed.getvalue()
    assert "/ids/websocket: {'sni': 'us-east-1.signin.aws'}" in out, out
    assert 'a' * 300 in out, out
    print('test-ws: all passed')
