#!/usr/bin/env python3
import json
import os
import ssl
import subprocess
import sys
from ast import literal_eval
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import requests

from rulesrv_websocket import WS_PATHS, serve_websocket  # CLAUDE: WebSocket streams from the IDS

CERT_FILE = 'cert.pem'  # server certificate (the IDS trusts this)
KEY_FILE = 'key.pem'    # server private key
CERT_IP = '10.230.10.171'   # must match RULESET_PROVIDER_IP in ids.c
RULES_FILE = 'yararules.txt'
MAX_RULE_LEN = 1024     # MAX_LEN_OF_RULESET in ids.c: the IDS only accepts rules shorter than this
MAX_BODY = 64 * 1024    # largest webhook body we will read
IDS_WEBHOOK = "https://us3.webhook.data.insight.rapid7.com/v1/ingress/b5e630d6-ed56-49e0-95ec-091d7aed3e4b"
WEBHOOK_TIMEOUT = 5     # seconds


@dataclass
class ids_alert:
    rule: str       # rule name from yararules.txt, e.g. "$r1"
    severity: int   # 1-9, 0 if the rule has none
    name: str       # the rule's description


@dataclass
class yara_rule:
    name: str
    wire: str          # the lines served on /rules/ids: parent ;{!}; then children ;{%};
    description: str
    severity: int


def ensure_cert():
    if os.path.isfile(CERT_FILE) and os.path.isfile(KEY_FILE):
        return
    # a cert without its key (or vice versa) is useless, so regenerate both
    print(f'{CERT_FILE}/{KEY_FILE} missing, generating a self-signed pair for {CERT_IP}', file=sys.stderr)
    old_umask = os.umask(0o077)  # key.pem is created 0600
    try:
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '365',
                        '-keyout', KEY_FILE, '-out', CERT_FILE,
                        '-subj', '/CN=rulesrv', '-addext', f'subjectAltName=IP:{CERT_IP}'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except FileNotFoundError:
        sys.exit('openssl not found: install it or create cert.pem/key.pem yourself')
    except subprocess.CalledProcessError as e:
        sys.exit(f'openssl failed:\n{e.stderr.decode()}')
    finally:
        os.umask(old_umask)
    os.chmod(CERT_FILE, 0o644)  # the cert is public; the IDS needs to read it


def split_rule(l):
    """'$r1 = "abc" {41 ??}#desc;5' -> ('$r1', ['"abc"', '{41 ??}'], 'desc;5'). First pattern is the parent, the rest are children."""
    name, v = (s.strip() for s in l.split('=', 1))
    patterns = []
    while v[:1] in ('"', '{'):
        if v[0] == '{':
            end = v.index('}') + 1
        else:
            # walk to the closing quote, skipping escape pairs (\" \\ \x..), so '"' '{' '#' inside the string stay in the pattern
            i = 1
            while v[i] != '"':
                i += 2 if v[i] == '\\' else 1
            end = i + 1
        patterns.append(v[:end])
        v = v[end:].lstrip()
    return name, patterns, v.removeprefix('#')


def pattern_bytes(pattern):
    """'{C7 41 ?? 41}' -> b'\\xc7A?A', '"abc"' -> b'abc'. '??' wildcards become 0x3F, which the IDS treats as any byte."""
    if pattern.startswith('{'):
        return bytes.fromhex(''.join(pattern[1:-1].split()).replace('??', '3F'))
    return literal_eval('b' + pattern)


def conv(raw, mark='!'):
    """b'abc' -> '0003;{!};616263' (a child uses mark '%'), or '' if the IDS would reject a rule this long."""
    return f'{len(raw):04X};{{{mark}}};{raw.hex().upper()}' if len(raw) < MAX_RULE_LEN else ''


def parse_comment(comment):
    """'Example 1;5' -> ('Example 1', 5). Severity is 0 when missing or not 1-9."""
    desc, sep, sev = comment.rpartition(';')
    if not sep:
        return comment.strip(), 0
    sev = sev.strip()
    return desc.strip(), int(sev) if sev.isdigit() and 1 <= int(sev) <= 9 else 0


def load_rules():
    """Rules in the order /rules/ids serves them."""
    rules = []
    seen = {}  # whole rule (parent + children) -> name
    with open(RULES_FILE) as f:
        for l in f.read().splitlines():
            if not l.strip() or l.lstrip().startswith('//'):
                continue
            name, patterns, comment = split_rule(l)
            raws = [pattern_bytes(p) for p in patterns]
            wires = [conv(raw, '%' if i else '!') for i, raw in enumerate(raws)]
            if not wires or not all(wires):  # a group is served whole or not at all
                print(f'{name}: no pattern, or one longer than {MAX_RULE_LEN - 1} bytes, not served', file=sys.stderr)
                continue
            if tuple(raws) in seen:  # the IDS reports the first of two identical rules, so this one never fires
                print(f'{name}: same patterns as {seen[tuple(raws)]}, alerts will be reported as {seen[tuple(raws)]}', file=sys.stderr)
            else:
                seen[tuple(raws)] = name
            rules.append(yara_rule(name, '\n'.join(wires), *parse_comment(comment)))
    return rules


def post_req(uri, data):
    try:
        resp = requests.post(uri, json=data, timeout=WEBHOOK_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f'webhook post failed: {e}', file=sys.stderr)


class H(BaseHTTPRequestHandler):
    def reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if urlparse(self.path).path in WS_PATHS:  # CLAUDE
            return serve_websocket(self)
        if urlparse(self.path).path != '/rules/ids':
            return self.reply(404, 'not found')
        body = '\n'.join([*(r.wire for r in load_rules()), '![%]!'])
        self.reply(200, body)

    def do_POST(self):
        if urlparse(self.path).path != '/webhook/ids':
            return self.reply(404, 'not found')
        try:
            length = int(self.headers.get('Content-Length', 0))
            if not 0 < length <= MAX_BODY:
                return self.reply(400, 'bad content length')
            data = json.loads(self.rfile.read(length))
            # ids.c sends the rule's 0 based position in the /rules/ids list it fetched, as a string: {"rule": "7"}
            idx = int(data['rule'])
        except (ValueError, KeyError, TypeError, OverflowError):  # OverflowError: {"rule": 1e999}
            return self.reply(400, 'body must be JSON with a "rule" index')

        rules = load_rules()
        if not 0 <= idx < len(rules):
            print(f'unknown rule index: {idx}', file=sys.stderr)
            return self.reply(404, 'unknown rule')
        rule = rules[idx]

        alert = ids_alert(rule=rule.name, severity=rule.severity, name=rule.description)
        print(f'alert: {asdict(alert)}')
        self.reply(200, 'ok')  # answer the IDS before the (possibly slow) forward to Rapid7
        post_req(IDS_WEBHOOK, asdict(alert))


if __name__ == '__main__':
    ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)

    srv = ThreadingHTTPServer(("0.0.0.0", 443), H)  # CLAUDE: threads, so an open WebSocket doesn't block rule fetches
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
