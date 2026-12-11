FROM python:3.12-slim-bookworm

# swaks + the Perl modules it needs for STARTTLS/TLS, SMTP AUTH and MX lookups
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        swaks libnet-ssleay-perl libio-socket-ssl-perl libauthen-sasl-perl libnet-dns-perl \
        openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh \
 && useradd --system --uid 10001 --home-dir /app siem \
 && mkdir -p /certs && chown siem:siem /certs

USER siem
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD python3 -c "import ssl,urllib.request as u; u.urlopen('https://127.0.0.1:8443/healthz', context=ssl._create_unverified_context(), timeout=4)"
ENTRYPOINT ["/entrypoint.sh"]
