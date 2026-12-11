"""Alert e-mail via swaks, hardened against command and option injection.

Nothing that reaches swaks is trusted, including configuration:

- swaks runs from an absolute path with an argument list and shell=False, so
  no shell ever parses a value.
- Every option is passed as a single `--option=value` token. Configuration
  values (addresses, server, port, HELO, user, TLS mode, timeout) must match a
  strict allowlist, or the send is refused. A value can therefore never start
  with `-`, and swaks re-parses even `--helo=--pipe=cmd` as its --pipe
  transport, so this matters.
- Free text (subject, rule text, summaries, matched data) is stripped to
  SAFE_TEXT: letters, digits, space and `. , : = _ / @ + -`. That removes shell
  metacharacters ( ` $ \\ ; | & < > ( ) { } [ ] ' " ! * ? ~ # ), control
  characters including CR/LF, and swaks' own %TOKEN% syntax.
- The final argv is checked against ARG_RE, and every body line against
  SAFE_TEXT, before swaks is started. Anything unexpected is refused.
- swaks gets a minimal environment. The inherited environment is not passed
  through, so no stray SWAKS_OPT_* can inject options. `--config` with no value
  disables ~/.swaksrc and embedded config files. The SMTP password travels only
  in SWAKS_OPT_auth_password, never in argv, and must be free of control
  characters.

Bodies are lists of single-line strings. body_bytes() is the only place line
breaks are added, because an e-mail body is multi-line by nature.
"""

import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import config, db, mitre

log = config.logger(__name__)
pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="mail")

SWAKS_BIN = "/usr/bin/swaks"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C"}
TLS_FLAGS = {
    "none": [],
    "optional": ["--tls-optional"],
    "starttls": ["--tls"],
    "tls": ["--tls-on-connect"],
}

UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9 .,:=_/@+\-]")
SAFE_TEXT = re.compile(r"^[A-Za-z0-9 .,:=_/@+\-]*$")
ARG_RE = re.compile(r"^--[a-z][a-z-]*(=[A-Za-z0-9 .,:=_/@+\-]*)?$")
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_RE = re.compile(rf"^{LABEL}(?:\.{LABEL})*$")
EMAIL_RE = re.compile(rf"^[A-Za-z0-9][A-Za-z0-9._+-]{{0,63}}@{LABEL}(?:\.{LABEL})+$")
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,255}$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

SAMPLE_LINES = 400
SAMPLE_VALUE_LIMIT = 500
LINE_WIDTH = 900            # SMTP caps lines at 998 octets
DETAIL_LINES = 15


# ---------------------------------------------------------------------------
# Sanitising and validation
# ---------------------------------------------------------------------------

def one_line(value, limit=None):
    """Collapse all whitespace, including CR/LF, to single spaces."""
    flat = " ".join(str(value).split())
    return flat[:limit] if limit else flat


def clean_text(value, limit=None):
    """Strip everything outside SAFE_TEXT, then collapse whitespace."""
    flat = " ".join(str(value).split())                 # CR/LF/tabs -> spaces first
    return one_line(UNSAFE_CHARS.sub("", flat), limit)


def checked(value, pattern, name):
    value = "" if value is None else str(value)
    if not pattern.match(value):
        raise ValueError(f"{name} is not allowed (must match {pattern.pattern})")
    return value


def checked_int(value, name, lo, hi):
    value = "" if value is None else str(value)
    if not value.isdigit() or not lo <= int(value) <= hi:
        raise ValueError(f"{name} must be an integer between {lo} and {hi}")
    return str(int(value))


def checked_password(value):
    value = value or ""
    if CONTROL_CHARS.search(value) or len(value) > 1024:
        raise ValueError("SMTP_PASSWORD contains control characters or is too long")
    return value


# ---------------------------------------------------------------------------
# Command, environment and body
# ---------------------------------------------------------------------------

def build_command(subject, alert_id=None):
    """argv for swaks. Raises ValueError if any configured value is unsafe."""
    timeout = checked_int(config.SMTP_TIMEOUT, "SMTP_TIMEOUT", 1, 600)
    cmd = [
        SWAKS_BIN,
        "--config",
        "--to=" + checked(config.ALERT_EMAIL_TO, EMAIL_RE, "ALERT_EMAIL_TO"),
        "--from=" + checked(config.ALERT_EMAIL_FROM, EMAIL_RE, "ALERT_EMAIL_FROM"),
        "--header=Subject: " + (clean_text(subject, 200) or "SIEM alert"),
        "--timeout=" + timeout,
        "--suppress-data",
        "--body=-",
    ]
    if alert_id is not None:
        cmd.append(f"--header=X-SIEM-Alert-Id: {int(alert_id)}")
    if config.SMTP_SERVER:
        cmd.append("--server=" + checked(config.SMTP_SERVER, HOST_RE, "SMTP_SERVER"))
    if config.SMTP_PORT:
        cmd.append("--port=" + checked_int(config.SMTP_PORT, "SMTP_PORT", 1, 65535))
    if config.SMTP_HELO:
        cmd.append("--helo=" + checked(config.SMTP_HELO, HOST_RE, "SMTP_HELO"))
    mode = (config.SMTP_TLS or "").lower()
    if mode not in TLS_FLAGS:
        raise ValueError(f"SMTP_TLS must be one of {', '.join(TLS_FLAGS)}")
    cmd += TLS_FLAGS[mode]
    if config.SMTP_USER:
        cmd += ["--auth", "--auth-user=" + checked(config.SMTP_USER, USER_RE, "SMTP_USER")]
    for arg in cmd[1:]:
        if not ARG_RE.match(arg):
            raise ValueError(f"refusing unsafe swaks argument {clean_text(arg.split('=', 1)[0], 40)}")
    return cmd


def build_env():
    env = dict(CHILD_ENV)
    if config.SMTP_USER:
        env["SWAKS_OPT_auth_password"] = checked_password(config.SMTP_PASSWORD)
    return env


def wrap_lines(lines, width=LINE_WIDTH):
    out = []
    for line in lines:
        while len(line) > width:
            out.append(line[:width])
            line = line[width:]
        out.append(line)
    return out


def body_bytes(lines):
    safe = wrap_lines([clean_text(line) for line in lines])
    for line in safe:
        if not SAFE_TEXT.match(line):
            raise ValueError("refusing unsafe body line")
    return "\n".join(safe + [""]).encode("ascii")


def flatten_output(returncode, output):
    """swaks transcript -> one line: exit code plus the last lines joined with ' | '."""
    tail = [one_line(line) for line in output.splitlines() if line.strip()][-DETAIL_LINES:]
    return one_line(f"exit {returncode}: " + " | ".join(tail))


def swaks(subject, lines, alert_id=None):
    try:
        cmd = build_command(subject, alert_id)
        env = build_env()
        body = body_bytes(lines)
        timeout = int(checked_int(config.SMTP_TIMEOUT, "SMTP_TIMEOUT", 1, 600)) * 3
    except ValueError as exc:
        return False, one_line(f"refused: {exc}")
    try:
        proc = subprocess.run(cmd, input=body, capture_output=True, env=env, shell=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, one_line(f"swaks did not run: {exc}")
    output = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    return proc.returncode == 0, flatten_output(proc.returncode, output)


# ---------------------------------------------------------------------------
# Message content
# ---------------------------------------------------------------------------

def flatten_sample(value, path=""):
    """Nested JSON -> `dotted.path = value` lines, which stay readable once stripped."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from flatten_sample(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from flatten_sample(item, f"{path}.{i}" if path else str(i))
    else:
        shown = "null" if value is None else str(value)
        yield f"{path or 'value'} = {shown[:SAMPLE_VALUE_LIMIT]}"


def sample_lines(sample):
    lines = list(flatten_sample(sample))
    if len(lines) > SAMPLE_LINES:
        lines = lines[:SAMPLE_LINES] + [f"... {len(lines) - SAMPLE_LINES} more values truncated"]
    return lines


def alert_lines(alert, rule):
    lines = [
        f"SIEM ALERT - {alert['criticality'].upper()}",
        "",
        f"Rule:          {alert['rule_name']}",
        f"Rule ID:       {alert.get('rule_id')}",
        f"Criticality:   {alert['criticality'].upper()}",
        f"Triggered:     {db.iso(alert['triggered_at'])}",
        f"Trigger:       {alert['trigger_type']}",
        f"Match count:   {alert['match_count']}",
        f"Alert ID:      {alert['id']}",
        f"Log ID:        {alert.get('log_id') or '-'}",
        f"MITRE tactics:    {mitre.describe_tactics(alert['mitre_tactics'])}",
        f"MITRE techniques: {', '.join(alert['mitre_techniques']) or '-'}",
        "",
        "Description:",
        rule.get("description") or "-",
        "",
        "Summary:",
        alert["summary"],
        "",
        "Recommended action:",
        rule.get("recommended_action") or "-",
    ]
    if config.PUBLIC_URL:
        lines += ["", f"Console: {config.PUBLIC_URL}"]
    lines += ["", "--- matched data ---"] + sample_lines(alert.get("sample"))
    return lines


def send_alert(alert, rule):
    subject = f"SIEM {alert['criticality'].upper()} - {alert['rule_name']}"
    ok, detail = swaks(subject, alert_lines(alert, rule), alert["id"])
    if not ok:
        log.warning("alert %s e-mail failed: %s", alert["id"], detail)
    db.rw.alerts.update_one({"_id": alert["id"]},
                            {"$set": {"email_status": "sent" if ok else "failed", "email_detail": detail}})


def submit_alert(alert, rule):
    pool.submit(send_alert, alert, rule)


def send_test():
    lines = [
        "This is a test message from the SIEM.",
        "",
        f"From: {config.ALERT_EMAIL_FROM}",
        f"To: {config.ALERT_EMAIL_TO}",
        f"SMTP server: {config.SMTP_SERVER or 'direct to recipient MX'}",
        f"Sent: {db.iso(db.utcnow())}",
    ]
    return swaks("SIEM test e-mail", lines)
