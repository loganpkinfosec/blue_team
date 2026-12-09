#!/usr/bin/env python3
"""Create a temporary self-signed certificate so nginx can start before
Let's Encrypt has issued a real one (first boot, or local testing).

Usage: selfsigned.py DOMAIN OUTPUT_DIR

Writes OUTPUT_DIR/privkey.pem (0600) and OUTPUT_DIR/fullchain.pem (0644), owned by
PROXY_UID (default 101, the nginx user in the proxy container). Uses the
"cryptography" package that ships with certbot, so no extra tools are needed.
"""
from __future__ import annotations

import datetime
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def write_atomic(path: Path, data: bytes, mode: int, uid: int | None) -> None:
    tmp = path.with_name("." + path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    if uid is not None:
        os.chown(tmp, uid, uid)
    os.replace(tmp, path)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    domain, out_dir = sys.argv[1], Path(sys.argv[2])
    uid = None if os.environ.get("SKIP_CHOWN") == "1" else int(os.environ.get("PROXY_UID", "101"))
    out_dir.mkdir(parents=True, exist_ok=True)

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domain),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Temporary self-signed certificate"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain), x509.DNSName("www." + domain)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_atomic(out_dir / "privkey.pem", key_pem, 0o600, uid)
    write_atomic(out_dir / "fullchain.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644, uid)
    print(f"selfsigned: wrote a 30-day self-signed certificate for {domain} and www.{domain} to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
