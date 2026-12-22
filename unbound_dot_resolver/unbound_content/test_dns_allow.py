"""Run: python3 test_dns_allow.py"""
import json
import dns_allow as d


def answer(name, *records):
    text = f";; opcode: QUERY, status: NOERROR, id: 1\n\n;; QUESTION SECTION:\n;{name}\tIN\t A\n"
    text += "\n;; ANSWER SECTION:\n" + "\n".join(records) + "\n\n;; ADDITIONAL SECTION:\nns.x.\t60\tIN\tA\t9.9.9.9\n"
    return json.dumps({"message": {"response_message": text}})


firewall = {"8.8.4.4"}  # stands in for the OPNsense alias


def fake_opnsense(action, body):
    if action == "list":
        return {"rows": [{"ip": ip} for ip in firewall]}
    (firewall.add if action == "add" else firewall.discard)(body["address"])
    return {"status": "done"}


d.opnsense, d.domains = fake_opnsense, ["good.com"]

d.handle(answer("WWW.Good.com.", "www.good.com.\t60\tIN\tCNAME\tcdn.net.", "cdn.net.\t60\tIN\tA\t1.1.1.1"))
d.handle(answer("good.com.", "good.com.\t60\tIN\tA\t0.0.0.0", "good.com.\t60\tIN\tA\t10.0.0.5"))
d.handle(answer("notgood.com.", "notgood.com.\t60\tIN\tA\t8.8.8.8"))
assert set(d.held) == {"1.1.1.1"}

d.sync()
assert firewall == {"1.1.1.1", "8.8.4.4"}, "adds ours, keeps what was there before a restart"

firewall.clear()
d.sync()
assert firewall == {"1.1.1.1", "8.8.4.4"}, "refills the alias after a firewall reboot"

d.held["1.1.1.1"] = ("www.good.com", 0)
d.sync()
assert firewall == {"8.8.4.4"}, "expired IPs are deleted"
print("ok")
