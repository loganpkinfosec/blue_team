#!/bin/sh
# Create .env from .env.example with random MongoDB passwords (won't overwrite).
set -eu
cd "$(dirname "$0")"
[ -e .env ] && { echo ".env already exists" >&2; exit 1; }
umask 077
sed -e "s/^MONGO_ROOT_PASSWORD=.*/MONGO_ROOT_PASSWORD=$(openssl rand -hex 24)/" \
    -e "s/^MONGO_PASSWORD=.*/MONGO_PASSWORD=$(openssl rand -hex 24)/" \
    -e "s/^MONGO_RO_PASSWORD=.*/MONGO_RO_PASSWORD=$(openssl rand -hex 24)/" \
    .env.example > .env
echo "wrote .env -- review SIEM_PUBLIC_URL, SIEM_TLS_SANS and the SMTP_* settings"
