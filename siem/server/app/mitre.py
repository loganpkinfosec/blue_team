"""MITRE ATT&CK Enterprise tactics, in kill-chain order."""

import re

TACTICS = [
    ("TA0043", "Reconnaissance"),
    ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]
TACTIC_IDS = {tid for tid, _ in TACTICS}
TACTIC_NAMES = dict(TACTICS)
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def describe_tactics(ids):
    return ", ".join(f"{t} {TACTIC_NAMES.get(t, '')}".strip() for t in ids) or "-"
