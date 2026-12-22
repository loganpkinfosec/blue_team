# Build dnstap_reader (the SIEM forwarder) in its own stage so gcc and the
# -dev headers stay out of the runtime image.
FROM debian:bookworm-slim AS dnstap-reader

RUN apt-get update

RUN apt-get install -y --no-install-recommends gcc libc6-dev libcurl4-openssl-dev libcjson-dev 

RUN apt full-upgrade -y

RUN rm -rf /var/lib/apt/lists/*

COPY dnstap_reader.c /src/dnstap_reader.c

RUN gcc -O2 -Wall -Wextra -o /src/dnstap_reader /src/dnstap_reader.c -lcurl -lcjson

FROM debian:bookworm-slim

RUN apt-get update 

RUN apt-get install -y --no-install-recommends unbound unbound-anchor ca-certificates golang-github-dnstap-golang-dnstap-cli libcurl4 libcjson1 logrotate python3 

RUN apt full-upgrade -y
 
RUN rm -rf /var/lib/apt/lists/*


COPY unbound.conf /etc/unbound/unbound.conf

COPY entrypoint.sh /usr/local/bin/entrypoint.sh

COPY logrotate.conf /etc/logrotate-unbound.conf

COPY allowlist.txt /etc/unbound/allowlist.txt

COPY dns_allow.py /usr/local/bin/dns_allow.py

COPY --from=dnstap-reader /src/dnstap_reader /usr/local/bin/dnstap_reader

RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/dns_allow.py && chmod 0644 /etc/logrotate-unbound.conf

RUN mkdir -p /var/lib/unbound /var/log/unbound /etc/unbound/tls 

RUN chown -R unbound:unbound /var/lib/unbound /var/log/unbound

VOLUME ["/etc/unbound/tls", "/var/lib/unbound"]

EXPOSE 53/udp 53/tcp 853/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD unbound-control status || exit 1

# Runs as root at start (needed to bind port 53/853 and read the mounted TLS
# key); unbound drops privilege to the "unbound" user itself per
# `username: "unbound"` in unbound.conf.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
