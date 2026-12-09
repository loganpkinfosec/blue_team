#!/bin/sh
# Run by the stock nginx entrypoint before nginx starts.
# Starts a small background watcher that reloads nginx gracefully when the
# certificate in /etc/nginx/tls changes (first issuance or a renewal by certbot).
set -eu

CERT=/etc/nginx/tls/fullchain.pem
INTERVAL="${CERT_WATCH_INTERVAL:-60}"

fingerprint() {
    stat -L -c '%Y:%s' "$CERT" 2>/dev/null || echo missing
}

(
    last=$(fingerprint)
    while sleep "$INTERVAL"; do
        now=$(fingerprint)
        [ "$now" = "$last" ] && continue
        sleep 5   # let the certbot hook finish swapping the key and the chain
        if nginx -t -q; then
            nginx -s reload && echo "cert-watch: certificate changed, nginx reloaded"
        else
            echo "cert-watch: certificate changed but 'nginx -t' failed, not reloading" >&2
        fi
        last=$(fingerprint)
    done
) &

echo "cert-watch: watching $CERT every ${INTERVAL}s"
