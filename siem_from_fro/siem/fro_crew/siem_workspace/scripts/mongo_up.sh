#!/usr/bin/env bash
# Start the dockerized MongoDB and wait until it is healthy. Creates secrets if missing.
# Falls back to `sg docker -c` when the current session lacks the docker group.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$DIR/scripts/setup_secrets.sh"

if docker info >/dev/null 2>&1; then
  dk() { docker "$@"; }
elif command -v sg >/dev/null && sg docker -c 'docker info' >/dev/null 2>&1; then
  dk() { local a; printf -v a '%q ' docker "$@"; sg docker -c "$a"; }
else
  echo "error: cannot talk to docker (not running, or user not in the docker group)" >&2; exit 1
fi

dk compose -f "$DIR/deploy/docker-compose.yml" up -d
for _ in $(seq 1 60); do
  st="$(dk inspect -f '{{.State.Health.Status}}' siem-mongo 2>/dev/null || true)"
  if [ "$st" = healthy ]; then echo "mongo healthy on 127.0.0.1:27017"; exit 0; fi
  sleep 2
done
echo "error: mongo not healthy after 120s (status: ${st:-unknown}); see: docker logs siem-mongo" >&2
exit 1
