#!/bin/sh
# Certificate loop for the Fulcrum Assurance stack.
#   1. Makes sure the proxy always has a certificate to load. Before Let's Encrypt
#      has issued one, that is a temporary self-signed certificate.
#   2. Obtains a Let's Encrypt certificate for DOMAIN and www.DOMAIN (webroot challenge).
#   3. Checks for renewal every 12 hours and installs renewed files for the proxy,
#      which reloads itself when the certificate changes.
#
# Environment (set in .env, passed by compose.yaml):
#   DOMAIN               apex domain, e.g. fulcrumassurance.com
#   LETSENCRYPT_EMAIL    account email for Let's Encrypt
#   LETSENCRYPT_STAGING  1 = staging CA (untrusted test certificates), 0 = production
#   LETSENCRYPT_ENABLED  0 = never contact Let's Encrypt (local testing)
set -u

: "${DOMAIN:?DOMAIN is not set}"
EMAIL="${LETSENCRYPT_EMAIL:-}"
ENABLED="${LETSENCRYPT_ENABLED:-1}"
STAGING="${LETSENCRYPT_STAGING:-1}"

WEBROOT="${WEBROOT:-/var/www/certbot}"
TLS_DIR="${TLS_DIR:-/tls}"
LE_DIR="${LE_DIR:-/etc/letsencrypt}"
LIVE="$LE_DIR/live/$DOMAIN"
RENEWAL_CONF="$LE_DIR/renewal/$DOMAIN.conf"
SELFSIGNED="${SELFSIGNED:-/usr/local/lib/fulcrum/selfsigned.py}"
INSTALL_CERT="${INSTALL_CERT:-/usr/local/bin/install-cert}"

RENEW_INTERVAL="${RENEW_INTERVAL:-43200}"   # 12 hours between renewal checks
RETRY_INTERVAL="${RETRY_INTERVAL:-3600}"    # 1 hour after a failure (stays well under Let's Encrypt's failed-validation limit)
STARTUP_DELAY="${STARTUP_DELAY:-30}"        # give the proxy time to start serving the challenge path

log() { echo "certbot-loop: $*"; }

# Sleep in the background so "docker stop" (SIGTERM) is handled immediately.
pause() { sleep "$1" & wait $!; }
trap 'log "stopping"; exit 0' TERM INT

# Copy the Let's Encrypt certificate to the proxy's directory if it differs.
install_if_changed() {
    if [ -s "$LIVE/fullchain.pem" ] && ! cmp -s "$LIVE/fullchain.pem" "$TLS_DIR/fullchain.pem"; then
        RENEWED_LINEAGE="$LIVE" TLS_DIR="$TLS_DIR" "$INSTALL_CERT"
    fi
}

idle_forever() {
    while :; do
        pause 86400
        log "$1"
    done
}

# ---- 1. Bootstrap -------------------------------------------------------------
mkdir -p "$WEBROOT"
if [ ! -s "$TLS_DIR/fullchain.pem" ] || [ ! -s "$TLS_DIR/privkey.pem" ]; then
    if [ -s "$LIVE/fullchain.pem" ]; then
        log "installing the existing Let's Encrypt certificate for the proxy"
        install_if_changed || exit 1
    else
        log "no certificate yet: creating a temporary self-signed one so the proxy can start"
        python3 "$SELFSIGNED" "$DOMAIN" "$TLS_DIR" || { log "self-signed bootstrap failed"; exit 1; }
    fi
fi

if [ "$ENABLED" != "1" ]; then
    log "LETSENCRYPT_ENABLED=$ENABLED: keeping the current certificate, not contacting Let's Encrypt"
    idle_forever "LETSENCRYPT_ENABLED=$ENABLED: still idle"
fi

case "$EMAIL" in
    *PLACEHOLDER* | *example.com | "" | *[!A-Za-z0-9._%+@-]*)
        log "LETSENCRYPT_EMAIL is not set to a real address ('$EMAIL'). Edit .env, then: docker compose up -d certbot"
        idle_forever "waiting for a valid LETSENCRYPT_EMAIL"
        ;;
    *@*.*) ;;
    *)
        log "LETSENCRYPT_EMAIL does not look like an email address ('$EMAIL')"
        idle_forever "waiting for a valid LETSENCRYPT_EMAIL"
        ;;
esac

# ---- 2 and 3. Issue, then renew -------------------------------------------------
STAGING_FLAG=""
if [ "$STAGING" = "1" ]; then
    STAGING_FLAG="--test-cert"
    log "using the Let's Encrypt STAGING CA (browsers will not trust this certificate)"
fi

log "waiting ${STARTUP_DELAY}s for the proxy to start"
pause "$STARTUP_DELAY"

while :; do
    have_cert=0
    have_staging=0
    [ -s "$LIVE/fullchain.pem" ] && have_cert=1
    grep -q "acme-staging" "$RENEWAL_CONF" 2>/dev/null && have_staging=1

    if [ "$have_cert" = 1 ] && { [ "$STAGING" = "1" ] || [ "$have_staging" = 0 ]; }; then
        # Normal case: renew if due (certbot decides; nothing happens otherwise).
        certbot renew --non-interactive --no-random-sleep-on-renew \
            --webroot -w "$WEBROOT" \
            --deploy-hook "$INSTALL_CERT"
        rc=$?
    else
        # First issuance, or replacing a staging certificate with a production one.
        renew_flag="--keep-until-expiring"
        if [ "$have_staging" = 1 ] && [ "$STAGING" != "1" ]; then
            log "replacing the staging certificate with a production certificate"
            renew_flag="--force-renewal"
        fi
        log "requesting a certificate for $DOMAIN and www.$DOMAIN"
        # shellcheck disable=SC2086  # STAGING_FLAG is intentionally unquoted (may be empty)
        certbot certonly --non-interactive --agree-tos --no-eff-email \
            --email "$EMAIL" \
            --webroot -w "$WEBROOT" \
            --cert-name "$DOMAIN" -d "$DOMAIN" -d "www.$DOMAIN" \
            --key-type ecdsa $STAGING_FLAG "$renew_flag" \
            --deploy-hook "$INSTALL_CERT"
        rc=$?
    fi

    install_if_changed

    if [ "$rc" -eq 0 ]; then
        pause "$RENEW_INTERVAL"
    else
        log "certbot exited with $rc; retrying in ${RETRY_INTERVAL}s (check DNS, ports 80/443 and the proxy logs)"
        pause "$RETRY_INTERVAL"
    fi
done
