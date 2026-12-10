"""WebSocket streams for rulesrv.py: the IDS sends JSON over wss://<server>/ids/websocket  (written by Claude)

Standard library only. rulesrv.py's do_GET hands any path in WS_PATHS to serve_websocket(),
which holds that connection's thread until the IDS closes it (so rulesrv.py must thread).
Testing: make test-ws
"""
import base64
import hashlib
import json
import struct
import sys
from urllib.parse import urlparse

WS_PATHS = {'/ids/websocket'}  # one path per stream: the uri the IDS passes to web_socket_connect()
MAX_MSG = 64 * 1024            # a bigger frame drops the connection
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'  # fixed by RFC 6455


def serve_websocket(h):
    """Upgrade rulesrv.py handler h's connection, then print each JSON message until the IDS closes it."""
    key = h.headers.get('Sec-WebSocket-Key')
    if h.headers.get('Upgrade', '').lower() != 'websocket' or not key:
        return h.reply(400, 'websocket upgrade required')

    h.protocol_version = 'HTTP/1.1'  # this response only: http.server's HTTP/1.0 101 is rejected by clients
    h.send_response(101)
    h.send_header('Upgrade', 'websocket')
    h.send_header('Connection', 'Upgrade')
    h.send_header('Sec-WebSocket-Accept', base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode())
    h.end_headers()
    h.close_connection = True  # when the stream ends, don't read the socket as another HTTP request

    path, peer = urlparse(h.path).path, h.client_address[0]
    try:
        while (msg := read_message(h.rfile, h.wfile)) is not None:
            try:
                print(f'{peer} {path}: {json.loads(msg)}', flush=True)
            except ValueError:  # bad JSON or bad UTF-8
                print(f'{peer} {path}: not JSON, dropped', file=sys.stderr)
    except (OSError, struct.error):  # the IDS vanished mid-frame
        pass
    print(f'{peer} {path}: closed', file=sys.stderr)


def read_message(r, w):
    """Payload of the next text or binary frame, or None once the client closes or breaks the protocol."""
    while True:
        head = r.read(2)
        if len(head) < 2:
            return None
        op, n = head[0] & 0x0F, head[1] & 0x7F
        if n == 126:
            n = struct.unpack('!H', r.read(2))[0]
        elif n == 127:
            n = struct.unpack('!Q', r.read(8))[0]
        if not head[1] & 0x80 or n > MAX_MSG:  # clients must mask (RFC 6455 5.1)
            return None
        mask, data = r.read(4), r.read(n)
        if len(data) < n:
            return None
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        if op == 0x8:  # close: answer with a close, as the RFC requires
            w.write(b'\x88\x00')
            return None
        if op in (0x1, 0x2):
            return data
        # ping, pong, continuation: the IDS sends none of these, so they're skipped
