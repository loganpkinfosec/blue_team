"""Injection tests for the swaks mailer.

Run inside the image (swaks installed):
    sudo docker compose run --rm -v ./server/tests:/app/tests --entrypoint python3 siem -m unittest -v tests.test_mailer
"""

import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

from app import config, mailer

HOSTILE = [
    "`touch /tmp/pwned`", "$(touch /tmp/pwned)", "${IFS}", "a; touch /tmp/pwned", "a | id", "a && id",
    "a > /etc/passwd", "a < /etc/shadow", "'quoted'", '"dq"', "back\\slash", "\\n%NEWLINE%%BODY%",
    "line1\r\nBcc: victim@example.com", "tab\there", "nul\x00byte", "!history", "*glob?[x]", "~root", "#comment",
    "--pipe=touch /tmp/pwned", "--server=evil.example",
]
SAFE_CONFIG = {
    "ALERT_EMAIL_TO": "to@example.com", "ALERT_EMAIL_FROM": "from@example.com", "SMTP_SERVER": None,
    "SMTP_PORT": None, "SMTP_TLS": "tls", "SMTP_USER": None, "SMTP_PASSWORD": None, "SMTP_HELO": None,
    "SMTP_TIMEOUT": "10", "PUBLIC_URL": "",
}


def patched(**overrides):
    return mock.patch.multiple(config, **{**SAFE_CONFIG, **overrides})


class CleanTextTests(unittest.TestCase):
    def test_hostile_text_is_stripped_to_safe_chars(self):
        for value in HOSTILE:
            cleaned = mailer.clean_text(value)
            self.assertRegex(cleaned, mailer.SAFE_TEXT, value)
            for ch in "`$\\;|&<>()[]{}'\"!*?~#%\r\n\t\x00":
                self.assertNotIn(ch, cleaned, value)

    def test_body_has_no_injectable_bytes(self):
        body = mailer.body_bytes(HOSTILE).decode("ascii")
        for line in body.split("\n"):
            self.assertRegex(line, mailer.SAFE_TEXT)
        self.assertNotIn("\r", body)
        self.assertNotIn("%", body)

    def test_flattened_sample_survives_stripping(self):
        lines = mailer.sample_lines({"user": {"name": "admin"}, "ips": ["10.0.0.1", "fe80::1"], "cmd": "$(id)"})
        cleaned = [mailer.clean_text(line) for line in lines]
        self.assertEqual(cleaned, ["user.name = admin", "ips.0 = 10.0.0.1", "ips.1 = fe80::1", "cmd = id"])


class CommandTests(unittest.TestCase):
    def assert_refused(self, **overrides):
        with patched(**overrides):
            with self.assertRaises(ValueError):
                mailer.build_command("subject")

    def test_every_config_value_is_validated(self):
        for value in HOSTILE:
            self.assert_refused(ALERT_EMAIL_TO=value)
            self.assert_refused(ALERT_EMAIL_FROM=value)
            self.assert_refused(SMTP_SERVER=value)
            self.assert_refused(SMTP_HELO=value)
            self.assert_refused(SMTP_USER=value)
            self.assert_refused(SMTP_PORT=value)
            self.assert_refused(SMTP_TLS=value)
            self.assert_refused(SMTP_TIMEOUT=value)

    def test_injection_inside_otherwise_valid_values(self):
        self.assert_refused(ALERT_EMAIL_TO="to@example.com;id")
        self.assert_refused(ALERT_EMAIL_TO="to@example.com --pipe=id")
        self.assert_refused(SMTP_SERVER="-smtp.example.com")
        self.assert_refused(SMTP_PORT="25 --pipe=id")
        self.assert_refused(SMTP_USER="-user")

    def test_hostile_subject_cannot_add_options_or_headers(self):
        with patched():
            for value in HOSTILE:
                cmd = mailer.build_command(value, alert_id=7)
                for arg in cmd[1:]:
                    self.assertRegex(arg, mailer.ARG_RE)
                    self.assertNotRegex(arg, r"[\r\n\x00]")
                self.assertEqual(sum(a.startswith(("--pipe", "--server")) for a in cmd), 0)

    def test_valid_config_builds_single_token_options(self):
        with patched(SMTP_SERVER="smtp.example.com", SMTP_PORT="465", SMTP_USER="siem@example.com",
                     SMTP_PASSWORD="p@ss w0rd;$(x)", SMTP_HELO="siem.example.com"):
            cmd = mailer.build_command("hello", alert_id=3)
            env = mailer.build_env()
        self.assertEqual(cmd[0], "/usr/bin/swaks")
        self.assertIn("--config", cmd)
        self.assertIn("--server=smtp.example.com", cmd)
        self.assertIn("--tls-on-connect", cmd)
        self.assertFalse(any("p@ss" in a for a in cmd), "password must never be in argv")
        self.assertEqual(env["SWAKS_OPT_auth_password"], "p@ss w0rd;$(x)")

    def test_password_with_control_chars_is_refused(self):
        with patched(SMTP_USER="user", SMTP_PASSWORD="pw\nSWAKS_OPT_pipe=id"):
            with self.assertRaises(ValueError):
                mailer.build_env()

    def test_child_env_is_minimal(self):
        with patched(), mock.patch.dict(os.environ, {"SWAKS_OPT_pipe": "touch /tmp/pwned", "HOME": "/root"}):
            env = mailer.build_env()
        self.assertEqual(env, mailer.CHILD_ENV)

    def test_refusal_is_reported_not_executed(self):
        with patched(SMTP_SERVER="--pipe=touch /tmp/pwned"), mock.patch("subprocess.run") as run:
            ok, detail = mailer.swaks("s", ["body"])
        run.assert_not_called()
        self.assertFalse(ok)
        self.assertTrue(detail.startswith("refused: SMTP_SERVER"))


class FakeSMTP(threading.Thread):
    """Minimal SMTP responder that records the DATA it receives."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.data = b""
        self.commands = []

    def run(self):
        conn, _ = self.sock.accept()
        f = conn.makefile("rb")
        conn.sendall(b"220 fake ESMTP\r\n")
        while True:
            line = f.readline()
            if not line:
                break
            self.commands.append(line.strip().decode())
            verb = line[:4].upper()
            if verb == b"DATA":
                conn.sendall(b"354 go\r\n")
                while (chunk := f.readline()) not in (b".\r\n", b""):
                    self.data += chunk
                conn.sendall(b"250 queued\r\n")
            elif verb == b"QUIT":
                conn.sendall(b"221 bye\r\n")
                break
            else:
                conn.sendall(b"250 ok\r\n")
        conn.close()
        self.sock.close()


class RealSwaksTests(unittest.TestCase):
    def test_hostile_content_is_delivered_inert(self):
        marker = os.path.join(tempfile.gettempdir(), "pwned")
        server = FakeSMTP()
        server.start()
        with patched(SMTP_SERVER="127.0.0.1", SMTP_PORT=str(server.port), SMTP_TLS="none"):
            ok, detail = mailer.swaks("$(touch /tmp/pwned) `id` %NEWLINE%Bcc: x@evil.example", HOSTILE, 42)
        server.join(10)
        self.assertTrue(ok, detail)
        self.assertFalse(os.path.exists(marker))
        self.assertIn("RCPT TO:<to@example.com>", server.commands)
        self.assertEqual(sum(c.startswith("RCPT TO") for c in server.commands), 1)
        data = server.data.decode()
        self.assertIn("X-SIEM-Alert-Id: 42", data)
        headers = data.split("\r\n\r\n", 1)[0].split("\r\n")
        self.assertFalse([h for h in headers if h.lower().startswith("bcc")])
        for ch in "`$\\;|&<>'\"%":
            self.assertNotIn(ch, data.split("\r\n\r\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
