#!/bin/sh
set -e

mkdir -p /run/unbound
chown unbound:unbound /run/unbound

# Bootstrap the DNSSEC root trust anchor once; persists on the
# /var/lib/unbound volume so this is skipped on subsequent container starts.
if [ ! -s /var/lib/unbound/root.key ]; then
    unbound-anchor -a /var/lib/unbound/root.key || true
    chown unbound:unbound /var/lib/unbound/root.key
fi

# Generate the unbound-control key/cert pair once, same persistence logic.
if [ ! -f /var/lib/unbound/unbound_control.pem ]; then
    unbound-control-setup -d /var/lib/unbound
    chown unbound:unbound /var/lib/unbound/unbound_*.key /var/lib/unbound/unbound_*.pem
fi

if [ ! -f /etc/unbound/tls/dot-server.key ] || [ ! -f /etc/unbound/tls/dot-server.pem ]; then
    echo "FATAL: /etc/unbound/tls/dot-server.{key,pem} not found." >&2
    echo "Mount your real internal-PKI cert/key there (see -v in the run example)." >&2
    exit 1
fi

# dnstap collector: unbound streams every client response (full answer
# section) to this socket; decode to JSON lines and append to the log volume.
rm -f /run/unbound/dnstap.sock
setpriv --reuid=unbound --regid=unbound --init-groups \
    sh -c '
        if [ -z "$OPNSENSE_URL" ]; then
            exec dnstap -u /run/unbound/dnstap.sock -j >> /var/log/unbound/dnstap.json
        fi
        # Same log, plus a copy of each answer to the OPNsense allowlister.
        dnstap -u /run/unbound/dnstap.sock -j | tee -a /var/log/unbound/dnstap.json |
            while :; do dns_allow.py; sleep 5; done' &
i=0
while [ ! -S /run/unbound/dnstap.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

# SIEM forwarder: dnstap_reader drains dnstap.json, POSTs each client
# response to $SIEM_WEBHOOK_URL and exits; rerun every 5s. Anything the
# webhook doesn't accept is appended back to dnstap.json for the next pass.
if [ -n "$SIEM_WEBHOOK_URL" ]; then
    setpriv --reuid=unbound --regid=unbound --init-groups sh -c '
        while :; do
            /usr/local/bin/dnstap_reader >> /var/log/unbound/dnstap_reader.log 2>&1
            sleep 5
        done' &
else
    echo "SIEM_WEBHOOK_URL not set -- dnstap SIEM forwarder disabled" >&2
fi

# Log rotation, see logrotate.conf. The unbound.log check retries a log_reopen
# that failed after a rename; unbound would keep writing to the rotated file.
setpriv --reuid=unbound --regid=unbound --init-groups sh -c '
    while :; do
        sleep 60
        logrotate -s /var/lib/unbound/logrotate.state /etc/logrotate-unbound.conf || true
        [ -e /var/log/unbound/unbound.log ] || unbound-control log_reopen || true
    done' &

exec unbound -c /etc/unbound/unbound.conf
