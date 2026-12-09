# Certificate manager: Let's Encrypt via the webroot (HTTP-01) challenge, with renewal.
# Runs as root inside the container with every capability dropped except CHOWN, which
# it needs to hand the certificate files to the proxy's unprivileged user (uid 101).
ARG CERTBOT_VERSION=v4.0.0
FROM certbot/certbot:${CERTBOT_VERSION}

COPY --chmod=0755 certbot/certbot-loop.sh /usr/local/bin/certbot-loop
COPY --chmod=0755 certbot/install-cert.sh /usr/local/bin/install-cert
COPY --chmod=0644 certbot/selfsigned.py /usr/local/lib/fulcrum/selfsigned.py

ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/usr/local/bin/certbot-loop"]
