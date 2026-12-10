import re
import ssl
import urllib.request

URL = "https://localhost:8888/crtical_assets"
ITEM_RE = re.compile(r"(.+)\[(.+)\]$")
SNMP_RE = re.compile(r"(true|false)(?:\[(.*?)\]\.([\d.]+)\[(.*)\])?$", re.I)


def _items(field):
    """'a[x],b[y]' -> [('a', 'x'), ('b', 'y')]"""
    return [ITEM_RE.match(i.strip()).groups() for i in field.split(",") if i.strip()]


def parse_asset(line):
    """IP:port[proto],...:hostname:CN[port],...;snmpbool[community].OID[value]"""
    host, _, snmp = line.partition(";")
    ip, ports, hostname, cns = host.split(":")
    enabled, community, oid, value = SNMP_RE.match(snmp.strip() or "false").groups()
    return {
        "ip": ip,
        "ports": [(int(p), proto.lower()) for p, proto in _items(ports)],
        "hostname": hostname,
        "cns": [(cn, int(p)) for cn, p in _items(cns)],
        "snmp": {"community": community, "oid": oid, "value": value} if enabled.lower() == "true" else None,
    }


def fetch_critical_assets():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # asset server uses a self-signed cert
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(URL, context=ctx, timeout=10) as r:
        return [parse_asset(l) for l in r.read().decode().splitlines() if l.strip()]


if __name__ == "__main__":
    assert parse_asset("10.0.0.5:22[tcp],161[udp]:web01:web01.corp[443],api.corp[8443];true[public].1.3.6.1.2.1.1.1.0[up]") == {
        "ip": "10.0.0.5",
        "ports": [(22, "tcp"), (161, "udp")],
        "hostname": "web01",
        "cns": [("web01.corp", 443), ("api.corp", 8443)],
        "snmp": {"community": "public", "oid": "1.3.6.1.2.1.1.1.0", "value": "up"},
    }
    assert parse_asset("10.0.0.6:80[tcp]:db01:;false")["snmp"] is None

    for critcal_asset in fetch_critical_assets():
        print(critcal_asset)
