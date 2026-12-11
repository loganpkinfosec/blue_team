#!/bin/sh
# Generate a self-signed certificate on first start (kept on the certs volume),
# then serve the API + GUI over HTTPS only.
set -eu

CERT=${SIEM_TLS_CERT:-/certs/siem.crt}
KEY=${SIEM_TLS_KEY:-/certs/siem.key}

if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
    SANS="DNS:localhost,DNS:siem,DNS:$(hostname),IP:127.0.0.1${SIEM_TLS_SANS:+,$SIEM_TLS_SANS}"
    echo "generating self-signed certificate, SAN: $SANS"
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256 -nodes \
        -days "${SIEM_TLS_DAYS:-825}" -subj "/CN=${SIEM_TLS_CN:-siem}" \
        -addext "subjectAltName=$SANS" \
        -addext "keyUsage=critical,digitalSignature" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$KEY" -out "$CERT"
    chmod 0644 "$CERT"
fi
echo "TLS certificate $(openssl x509 -in "$CERT" -noout -fingerprint -sha256)"
openssl x509 -in "$CERT" -noout -ext subjectAltName | tail -n +2

exec uvicorn app.main:app --host 0.0.0.0 --port 8443 --workers 1 \
    --ssl-keyfile "$KEY" --ssl-certfile "$CERT" --no-server-header
