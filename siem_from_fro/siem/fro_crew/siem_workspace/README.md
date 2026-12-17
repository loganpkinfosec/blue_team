# SIEM

## Run it

Needs gcc, make, openssl, curl and docker (your user in the `docker` group).

    scripts/siem.sh            # build, start mongo, siemd, collector, nginx; wait until https://gaia:8080 answers
    scripts/siem.sh status     # siemd, collector, nginx, mongo
    scripts/siem.sh stop       # stop nginx, collector, siemd (add --all to also stop mongo)

Then open https://gaia:8080 and log in with the `admin_key` line in `deploy/siemd.conf`.

- If `gaia` does not resolve, add `127.0.0.1 gaia` to `/etc/hosts` (the script tells you).
- The cert is self-signed: import `deploy/certs/gaia.crt` into the browser or accept the warning.
- nginx (HTTPS on port 8080 only) routes `/hook/` to the collector (127.0.0.1:9444) and everything else to siemd
  (127.0.0.1:9443). The UI and webhook URLs are all on https://gaia:8080 (`base_url` in `deploy/siemd.conf`).
- nginx bind-mounts single files, so after changing `deploy/nginx/nginx.conf` recreate the container (a reload
  does not see the new file), then check the config:

      docker compose -f deploy/docker-compose.yml up -d --force-recreate nginx
      docker exec siem-nginx nginx -t
- Logs: `deploy/run/siemd.log`, `deploy/run/collector.log`, `docker logs siem-nginx`. Tests: `make -C server test`, `tests/e2e.sh`.
