# Fulcrum Assurance website: Docker cheat sheet

Commands to run the Fulcrum Assurance website (fulcrumassurance.com) locally and in production.
The site is a static HTML/CSS site served by three hardened containers.

- **Code location:** `/home/user/behemoth/fulcrum-assurance-site/`. Run every command below from that folder.
- **Full reference:** `README.md` in that folder (architecture, security settings, placeholders).

```
Internet --80/443--> proxy (nginx: TLS, security headers, rate limits)
                       |  internal network only
                       v
                     web (nginx: static files)

certbot --> Let's Encrypt (gets and renews certificates; proxy reloads on change)
```

| Service | What it does | Exposed |
|---------|--------------|---------|
| `proxy` | Reverse proxy: HTTPS, security headers, rate limits | 80 and 443 (8080/8443 locally) |
| `web` | Serves the files in `site/` | Nothing, internal network only |
| `certbot` | Gets and renews Let's Encrypt certificates | Nothing, outbound only |

---

## 0. Docker access

If you see `permission denied ... /var/run/docker.sock`, your user can't reach the Docker daemon.
Pick one fix:

```sh
# Option 1: prefix every docker command with sudo (simplest)
sudo docker compose ps

# Option 2: add yourself to the docker group (log out and back in after).
# The docker group is root-equivalent; only do this on a machine you control.
sudo usermod -aG docker "$USER"
```

**Qubes OS note:** in a template-based AppVM, only `/home`, `/rw` and `/usr/local` survive a reboot.
- **Docker group:** to keep the membership, add the `usermod` line to `/rw/config/rc.local`, or run it in the template.
- **Images and volumes:** Docker keeps them in `/var/lib/docker`, which is reset on reboot. For local previews that's fine, just rebuild. To keep them, configure Qubes `bind-dirs` for `/var/lib/docker`.

Optional shortcut for the local commands below:

```sh
alias dcl='sudo docker compose --env-file .env.local'
```

---

## 1. Quick look: pages only (no Docker)

```sh
cd /home/user/behemoth/fulcrum-assurance-site
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
# open http://127.0.0.1:8000/   (Ctrl-C to stop)
```

Good for checking content and layout. Security headers and the styled 404 page only apply in the container stack.

---

## 2. Full stack locally (localhost only, self-signed certificate)

```sh
cd /home/user/behemoth/fulcrum-assurance-site
cp .env.local.example .env.local                                   # first time only

sudo docker compose --env-file .env.local up -d --build            # build and start
sudo docker compose --env-file .env.local ps                       # wait until all three say "healthy"
```

Open **https://localhost:8443/** and accept the self-signed certificate warning.
Go straight to 8443: `http://localhost:8080/` redirects to port 443, which isn't bound locally.

Local mode binds only to 127.0.0.1 and never contacts Let's Encrypt (`LETSENCRYPT_ENABLED=0`).

### Check that it works

```sh
curl -skI https://localhost:8443/                                       # 200 plus security headers
curl -sk  https://localhost:8443/nope -o /dev/null -w '%{http_code}\n'  # 404
sudo docker compose --env-file .env.local exec proxy nginx -t           # proxy config test
sudo docker compose --env-file .env.local run --rm --no-deps web nginx -t   # web config test
```

### Stop

```sh
sudo docker compose --env-file .env.local down        # stop and remove containers (keeps volumes)
sudo docker compose --env-file .env.local down -v     # also delete volumes (certificates): full reset
```

---

## 3. Everyday commands

Locally, add `--env-file .env.local` after `docker compose`, or use the `dcl` alias. In production, plain `docker compose` reads `.env`.

| Task | Command |
|------|---------|
| Start (build if needed) | `docker compose up -d --build` |
| Status and health | `docker compose ps` |
| Follow all logs | `docker compose logs -f` |
| Logs for one service | `docker compose logs -f proxy` (or `web`, `certbot`) |
| Logs from the last day | `docker compose logs --since 24h certbot` |
| Restart one service | `docker compose restart proxy` |
| Publish site content changes | edit files in `site/`, then `docker compose up -d --build web` |
| Shell inside a container | `docker compose exec proxy sh` |
| Test nginx config | `docker compose exec proxy nginx -t` |
| Stop everything | `docker compose down` |
| Rebuild with newer base images | `docker compose build --pull && docker compose up -d` |
| Free disk space (unused images) | `docker image prune` |

---

## 4. Production deploy (Linux server with a public IP)

### 4.1 DNS

| Name | Type | Value |
|------|------|-------|
| `fulcrumassurance.com` | A | server IP |
| `www.fulcrumassurance.com` | A | server IP |
| `fulcrumassurance.com` | CAA (recommended) | `0 issue "letsencrypt.org"` |

Add AAAA records only if port 80 is reachable over IPv6, because Let's Encrypt prefers IPv6 when an AAAA record exists.

### 4.2 Firewall: allow only SSH, 80 and 443

```sh
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

### 4.3 Configure

```sh
cp .env.example .env
nano .env      # set LETSENCRYPT_EMAIL; keep LETSENCRYPT_STAGING=1 for the first run
```

### 4.4 First start and certificate

```sh
docker compose up -d --build
docker compose ps                    # all three "healthy"
docker compose logs -f certbot       # watch the staging (test) certificate get issued
```

When the staging certificate works, switch to a real one:

```sh
sed -i 's/^LETSENCRYPT_STAGING=1/LETSENCRYPT_STAGING=0/' .env
docker compose up -d certbot
docker compose logs proxy | grep cert-watch     # "certificate changed, nginx reloaded"
```

If issuance fails, check DNS, the firewall and `docker compose logs proxy`, then retry with `docker compose restart certbot`.

### 4.5 Verify

```sh
curl -sI http://fulcrumassurance.com/          # 301 to https
curl -sI https://www.fulcrumassurance.com/     # 301 to the apex domain
curl -sI https://fulcrumassurance.com/         # 200 with security headers
openssl s_client -connect fulcrumassurance.com:443 -servername fulcrumassurance.com -tls1_1 </dev/null   # must fail
```

Then aim for an A+ on https://securityheaders.com/ and https://www.ssllabs.com/ssltest/.

### 4.6 Certificates and backups

Renewal is automatic. certbot checks every 12 hours and the proxy reloads itself.

```sh
docker compose exec certbot certbot certificates                                  # expiry dates
docker compose exec certbot certbot renew --dry-run --webroot -w /var/www/certbot  # test renewal

# Back up the Let's Encrypt account and certificates
docker run --rm -v fulcrum-assurance_letsencrypt:/data:ro -v "$PWD":/backup alpine \
  tar czf /backup/letsencrypt-backup.tgz -C /data .
```

---

## 5. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `permission denied ... docker.sock` | Use `sudo`, or see section 0 |
| A service shows `unhealthy` | `docker compose logs <service>`; the proxy waits for `web` and `certbot` to be healthy |
| `Set DOMAIN in .env` or `Set LETSENCRYPT_EMAIL in .env` | Missing `.env`: copy `.env.example` (production) or use `--env-file .env.local` (local) |
| Browser warns about the certificate in production | Still on the staging or bootstrap certificate: finish step 4.4 |
| Port 80 or 443 already in use | `sudo ss -ltnp 'sport = :80'` shows what's using it; stop that service |
| Site changes don't show up | Content is baked into the image: `docker compose up -d --build web` |
