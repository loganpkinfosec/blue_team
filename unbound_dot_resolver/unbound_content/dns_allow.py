#!/usr/bin/env python3
"""Allow clients through OPNsense only to IPs that allowlisted domains resolved to.

entrypoint.sh pipes every DNS answer in here. An IPv4 answered for a domain in
allowlist.txt stays in the OPNsense alias until HOLD seconds after it was last
answered. Once a minute sync() makes the alias match `held` exactly, so an IP
added to the alias by hand gets removed: put those in a different alias.
"""
import base64, ipaddress, json, os, queue, re, ssl, sys, threading, time, urllib.request

ALLOWLIST = "/etc/unbound/allowlist.txt"
OPNSENSE_CERT = "/etc/unbound/tls/opnsense.pem"  # only needed if its cert is self-signed
HOLD = 3600  # must stay above cache-max-ttl in unbound.conf: clients cache that long
SYNC_EVERY = 60

held = {}  # ip -> (domain, time it expires)
held_lock = threading.Lock()
new_ips = queue.Queue()
domains = []
adopted = False


def allowed(name):
    return any(name == d or name.endswith("." + d) for d in domains)


def parse(line):
    """One dnstap JSON line -> (name the client asked for, [IPv4 answers])."""
    text = json.loads(line)["message"]["response_message"]
    name = re.search(r"QUESTION SECTION:\n;(\S+)", text)[1].lower().rstrip(".")
    answers = text.partition(";; ANSWER SECTION:\n")[2].partition("\n\n")[0]
    return name, re.findall(r"^\S+\t\d+\tIN\tA\t(\S+)$", answers, re.M)


def handle(line):
    name, ips = parse(line)
    if not allowed(name):
        return
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:  # internal IPs, and 0.0.0.0 from Cloudflare blocks
            continue
        with held_lock:
            is_new = ip not in held
            held[ip] = (name, time.monotonic() + HOLD)
        if is_new:
            new_ips.put(ip)


def opnsense(action, body):
    login = os.environ["OPNSENSE_KEY"] + ":" + os.environ["OPNSENSE_SECRET"]
    request = urllib.request.Request(
        f"{os.environ['OPNSENSE_URL']}/api/firewall/alias_util/{action}/{os.environ['OPNSENSE_ALIAS']}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Basic " + base64.b64encode(login.encode()).decode()})
    tls = ssl.create_default_context()
    if os.path.exists(OPNSENSE_CERT):
        tls = ssl.create_default_context(cafile=OPNSENSE_CERT)
        tls.check_hostname = False  # that exact cert is the check, it rarely names the IP
    with urllib.request.urlopen(request, timeout=5, context=tls) as response:
        return json.load(response)


def change(action, ip):
    reply = opnsense(action, {"address": ip})
    if reply.get("status") != "done":
        raise RuntimeError(f"{action} {ip}: {reply}")
    domain = held[ip][0] if ip in held else "expired"
    print(action, ip, domain, flush=True)


def sync():
    global adopted
    on_firewall = {row["ip"] for row in opnsense("list", {"rowCount": -1})["rows"]}
    now = time.monotonic()
    with held_lock:
        if not adopted:  # after a restart, keep what was already allowed for one more HOLD
            for ip in on_firewall:
                held.setdefault(ip, ("from-before-restart", now + HOLD))
            adopted = True
        for ip in [ip for ip, (_, expires) in held.items() if expires < now]:
            del held[ip]
        wanted = set(held)
    for ip in wanted - on_firewall:
        change("add", ip)
    for ip in on_firewall - wanted:
        change("delete", ip)


def firewall_loop():
    """The only thread that calls OPNsense, so a slow firewall never holds up DNS logging."""
    next_sync = 0
    while True:
        try:
            if time.monotonic() >= next_sync:
                next_sync = time.monotonic() + SYNC_EVERY
                sync()
            change("add", new_ips.get(timeout=1))
        except queue.Empty:
            pass
        except Exception as error:  # the next sync() retries whatever failed
            print("opnsense:", error, flush=True)


if __name__ == "__main__":
    lines = open(ALLOWLIST).read().lower().splitlines()
    domains = [d for d in (line.split("#")[0].strip(" \t*.") for line in lines) if d]
    threading.Thread(target=firewall_loop, daemon=True).start()
    for line in sys.stdin:
        try:
            handle(line)
        except Exception as error:
            print("skipped a dnstap line:", repr(error), flush=True)
