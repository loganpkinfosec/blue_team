#!/usr/bin/env python3
import json
import os
import ssl
import subprocess
import sys
from ast import literal_eval
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

CERT_FILE = 'cert.pem'  # server certificate (the IDS trusts this)
KEY_FILE = 'key.pem'    # server private key
CERT_IP = '10.230.10.171'   # must match RULESET_PROVIDER_IP in ids.c
RULES_FILE = 'yararules.txt'
MAX_RULE_LEN = 1024     # MAX_LEN_OF_RULESET in ids.c: the IDS only accepts rules shorter than this
MAX_BODY = 64 * 1024    # largest webhook body we will read
IDS_WEBHOOK = "https://us3.webhook.data.insight.rapid7.com/v1/ingress/b5e630d6-ed56-49e0-95ec-091d7aed3e4b"

@dataclass
class ids_alert:
    rule: str       # rule name from yararules.txt, e.g. "$r1"
    severity: int   # 1-9, 0 if the rule has none
    name: str       # the rule's description


@dataclass
class yara_rule:
    name: str
    wire: str          # the line served on /rules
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
    """'$r1 = "abc"#desc;5' -> ('$r1', '"abc"', 'desc;5')"""
    name, v = (s.strip() for s in l.split('=', 1))
    if v.startswith('{'):
        end = v.index('}') + 1
    else:
        # walk to the closing quote, skipping \x escapes, so a '"' or '#' inside the string stays in the pattern
        i = 1
        while v[i] != '"':
            i += 2 if v[i] == '\\' else 1
        end = i + 1
    return name, v[:end], v[end:].strip().removeprefix('#')


def conv(pattern):
    h = ''.join(pattern[1:-1].split()).replace('??', '3F') if pattern.startswith('{') else literal_eval('b' + pattern).hex()
    return f'{len(h) // 2:04X};{{!}};{h}' if len(h) // 2 < MAX_RULE_LEN else ''


def parse_comment(comment):
    """'Example 1;5' -> ('Example 1', 5). Severity is 0 when missing or not 1-9."""
    desc, sep, sev = comment.rpartition(';')
    if not sep:
        return comment.strip(), 0
    sev = sev.strip()
    return desc.strip(), int(sev) if sev.isdigit() and 1 <= int(sev) <= 9 else 0


def load_rules():
    """Rules in the order /rules serves them, so list index == the rule number the IDS reports."""
    rules = []
    with open(RULES_FILE) as f:
        for l in f.read().splitlines():
            if not l.strip() or l.lstrip().startswith('//'):
                continue
            name, pattern, comment = split_rule(l)
            wire = conv(pattern)
            if not wire:
                print(f'{name}: longer than {MAX_RULE_LEN - 1} bytes, not served', file=sys.stderr)
                continue
            rules.append(yara_rule(name, wire, *parse_comment(comment)))
    return rules


def find_rule(rules, key):
    """key is the IDS's rule index (0-based, as int or digit string) or a rule name with or without '$'."""
    if isinstance(key, int) and not isinstance(key, bool) or isinstance(key, str) and key.isdigit():
        i = int(key)
        return rules[i] if 0 <= i < len(rules) else None
    if isinstance(key, str):
        key = key.lstrip('$')
        return next((r for r in rules if r.name.lstrip('$') == key), None)
    return None


def post_req(uri, data):
    requests.post(uri, json=data) 

class H(BaseHTTPRequestHandler):
    def reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if urlparse(self.path).path == '/rules/ids':
            body = '\n'.join([*(r.wire for r in load_rules()), '![%]!'])
            self.reply(200, body)
        else:
            return self.reply(404, 'not found')


    def do_POST(self):
        
        try:
            length = int(self.headers.get('Content-Length', 0))
            if not 0 < length <= MAX_BODY:
                return self.reply(400, 'bad content length')
        except (ValueError, KeyError, TypeError):
            return self.reply(400, 'body must be JSON with a "rule" field')
        
        if urlparse(self.path).path == '/webhook/ids':
            data = json.loads(self.rfile.read(length))
            key = data['rule']
            rule = find_rule(load_rules(), key)
            alert = ids_alert(rule=rule.name, severity=rule.severity, name=rule.description)
            print(alert.json())
            #post_req(IDS_WEBHOOK, alert)
            if rule is None:
                return self.reply(404, 'unknown rule')
        
        else:
            return self.reply(404, 'not found')

     

        
        # Requests post req alert via JSON to rapid7 webhook URL that will be defined in GLOBAL scope 
        # nothing is done with the alert yet
        self.reply(200, 'ok')


ensure_cert()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(CERT_FILE, KEY_FILE)

srv = HTTPServer(("0.0.0.0", 443), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
