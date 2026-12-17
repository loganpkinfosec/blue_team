#!/bin/sh
# gen_cert.sh — self-signed TLS cert for siemd (CN=gaia, SAN gaia/localhost/127.0.0.1).
# Usage: scripts/gen_cert.sh [--force]   Output: deploy/certs/gaia.{crt,key} (key mode 0600)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIR="$ROOT/deploy/certs"
CRT="$DIR/gaia.crt"
KEY="$DIR/gaia.key"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1
if [ -e "$CRT" ] || [ -e "$KEY" ]; then
  if [ "$FORCE" -ne 1 ]; then
    echo "gen_cert: $CRT or $KEY exists; use --force to overwrite" >&2
    exit 0
  fi
fi
umask 077
mkdir -p "$DIR"
TMPKEY=$(mktemp "$DIR/.key.XXXXXX")
TMPCRT=$(mktemp "$DIR/.crt.XXXXXX")
trap 'rm -f "$TMPKEY" "$TMPCRT"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$TMPKEY" -out "$TMPCRT" -days 825 -sha256 \
  -subj "/CN=gaia" \
  -addext "subjectAltName=DNS:gaia,DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"
chmod 600 "$TMPKEY"
chmod 644 "$TMPCRT"
mv -f "$TMPKEY" "$KEY"
mv -f "$TMPCRT" "$CRT"
echo "gen_cert: wrote $CRT and $KEY (key mode 0600)"
