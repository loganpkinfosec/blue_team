#!/bin/sh
# Certbot deploy hook (also called by certbot-loop).
# Copies the current certificate and key into the shared "tls" volume for the proxy,
# which runs as uid 101. The key stays mode 0600, owned by that uid only.
# Files are written next to the target and renamed into place, so the proxy never
# sees a half-written file.
set -eu

SRC="${RENEWED_LINEAGE:?RENEWED_LINEAGE is not set}"
DST="${TLS_DIR:-/tls}"
PROXY_UID="${PROXY_UID:-101}"

umask 077
cp "$SRC/fullchain.pem" "$DST/.fullchain.pem.new"
cp "$SRC/privkey.pem" "$DST/.privkey.pem.new"
chmod 0644 "$DST/.fullchain.pem.new"
chmod 0600 "$DST/.privkey.pem.new"
chown "$PROXY_UID:$PROXY_UID" "$DST/.fullchain.pem.new" "$DST/.privkey.pem.new"
mv -f "$DST/.privkey.pem.new" "$DST/privkey.pem"
mv -f "$DST/.fullchain.pem.new" "$DST/fullchain.pem"

echo "install-cert: installed the certificate from $SRC; the proxy reloads within about a minute"
