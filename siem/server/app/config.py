"""Runtime configuration, all from environment variables."""

import logging
import os


def env(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


# Logging: every module logs as <SIEM_LOG_NAME>.<module>, e.g. siem.db
LOG_NAME = env("SIEM_LOG_NAME", "siem")
LOG_LEVEL = env("SIEM_LOG_LEVEL", "INFO").upper()


def logger(module_name):
    """Logger for a module, from its __name__ (app.db -> <SIEM_LOG_NAME>.db)."""
    return logging.getLogger(f"{LOG_NAME}.{module_name.rsplit('.', 1)[-1]}")


MONGO_HOST = env("MONGO_HOST", "mongo")
MONGO_PORT = int(env("MONGO_PORT", "27017"))
MONGO_DATABASE = env("MONGO_DATABASE", "siem")
MONGO_USER = env("MONGO_USER", "siem")
MONGO_PASSWORD = env("MONGO_PASSWORD", "")
MONGO_RO_USER = env("MONGO_RO_USER", "siem_ro")
MONGO_RO_PASSWORD = env("MONGO_RO_PASSWORD", "")

# Base URL shown in the GUI for ingest endpoints, e.g. https://10.0.0.5:8443.
# Unset = whatever URL the browser used to reach the GUI.
PUBLIC_URL = (env("SIEM_PUBLIC_URL") or "").rstrip("/")
# Per ingest request (one POST, whether it holds one event or a batch).
MAX_BODY_BYTES = int(env("SIEM_MAX_BODY_BYTES", str(1024 * 1024)))
TLS_CERT_FILE = env("SIEM_TLS_CERT", "/certs/siem.crt")

# Pipeline alert rules
RULE_TIMEOUT_MS = int(env("SIEM_RULE_TIMEOUT_MS", "10000"))
RULE_MAX_ROWS = int(env("SIEM_RULE_MAX_ROWS", "10000"))
SCHEDULER_TICK_SECONDS = float(env("SIEM_SCHEDULER_TICK", "5"))
# A scheduled rule checks a window this long after it ends, so logs stamped
# before the end but still being inserted are in it. Must exceed the slowest
# ingest insert; ingest logs a warning when one takes over half of it.
RULE_LAG_SECONDS = float(env("SIEM_RULE_LAG_SECONDS", "10"))

# Alert e-mail (sent with swaks)
ALERT_EMAIL_TO = env("ALERT_EMAIL_TO", "loganpkinfosec@gmail.com")
ALERT_EMAIL_FROM = env("ALERT_EMAIL_FROM", "siem@loganklein.tech")
SMTP_SERVER = env("SMTP_SERVER")            # unset = deliver straight to the recipient's MX
SMTP_PORT = env("SMTP_PORT")
SMTP_TLS = env("SMTP_TLS", "tls")           # tls (implicit, default) | starttls | optional | none
SMTP_USER = env("SMTP_USER")
SMTP_PASSWORD = env("SMTP_PASSWORD")
SMTP_HELO = env("SMTP_HELO")
SMTP_TIMEOUT = env("SMTP_TIMEOUT", "60")
