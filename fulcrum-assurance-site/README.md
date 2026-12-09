# Fulcrum Assurance website

Marketing site for **Fulcrum Assurance LLC** (fulcrumassurance.com): a static HTML/CSS site
served by a hardened, containerized nginx stack with automatic Let's Encrypt certificates.

- No JavaScript, no web fonts, no CDNs, no trackers, no cookies, no forms.
- Strict Content-Security-Policy (`default-src 'none'`), HSTS, TLS 1.2/1.3 only.
- Three small containers, all with read-only root filesystems, `cap_drop: [ALL]`,
  `no-new-privileges`, memory/CPU/PID limits and health checks.

Items still marked **[PLACEHOLDER]** are listed in the [checklist](#placeholder-checklist) at the end.

---

## Architecture

```
                         Internet
                            |
                 80/tcp     |     443/tcp
                            v
        +--------------------------------------------+
        | proxy  (nginx, uid 101, no capabilities)   |    networks: frontend + backend
        |  - HTTP -> HTTPS redirect, ACME challenge  |
        |  - TLS 1.2/1.3 termination                 |
        |  - security headers, CSP, rate limits, gzip|
        +--------------------------------------------+
             |  http://web:8080            ^   ^ read-only volumes:
             |  (backend: internal,        |   |  tls/          certificate + key
             |   no internet access)       |   |  acme-webroot/ challenge files
             v                             |   |
        +----------------------+     +--------------------------------------+
        | web (nginx, uid 101) |     | certbot (root in container, CHOWN    |
        |  static files only,  |     |  only) - bootstrap cert, issue, renew |---> Let's Encrypt
        |  baked into image    |     |  network: egress (outbound only)      |     (HTTPS API)
        +----------------------+     +--------------------------------------+
```

| Service   | Image (pinned)                                   | Runs as | Network(s)          | Published ports |
|-----------|--------------------------------------------------|---------|---------------------|-----------------|
| `web`     | `nginxinc/nginx-unprivileged:1.28.0-alpine` + site | uid 101 | `backend` (internal) | none            |
| `proxy`   | `nginxinc/nginx-unprivileged:1.28.0-alpine` + config | uid 101 | `frontend`, `backend` | 80 -> 8080, 443 -> 8443 |
| `certbot` | `certbot/certbot:v4.0.0` + scripts               | root in container, only `CAP_CHOWN` | `egress` | none |

How the pieces fit:

1. **web** serves the files in `site/`, which are copied into the image at build time
   (owned by root, read-only to nginx). It sets cache headers and serves `404.html`.
   It has no route to the internet and no published ports.
2. **proxy** is the only service reachable from outside. nginx listens on 8080/8443
   inside the container, so it needs no capabilities at all; the host maps 80 and 443
   to those ports. Its server blocks are rendered from `proxy/templates/` at start-up
   (only `${DOMAIN}` and `${NGINX_LOCAL_RESOLVERS}` are substituted).
3. **certbot** makes sure a certificate always exists, obtains the real one with the
   webroot (HTTP-01) challenge, and checks for renewal every 12 hours. Its deploy hook
   copies the certificate and key to the shared `tls` volume and hands them to uid 101,
   the proxy's user (key mode 0600). That `chown` is the only reason certbot runs as
   root, and `CAP_CHOWN` is the only capability it keeps.
4. The proxy watches the certificate file and does a graceful `nginx -s reload`
   (after `nginx -t`) within about a minute of a change.

### Security settings at a glance

| Area | Setting |
|------|---------|
| TLS | TLS 1.2 and 1.3 only; ECDHE + AEAD ciphers (Mozilla "intermediate" without DHE); session tickets off; ECDSA P-256 certificates |
| OCSP stapling | Off on purpose: Let's Encrypt shut down OCSP in 2025 and its certificates carry no OCSP URL. Commented directives in `proxy/nginx.conf` if you change CA. |
| Unknown hosts | HTTP: connection closed (444). HTTPS: TLS handshake rejected (`ssl_reject_handshake`). |
| Headers | HSTS (2 years, includeSubDomains), CSP, X-Content-Type-Options, X-Frame-Options DENY, Referrer-Policy no-referrer, Permissions-Policy (all powerful features off), COOP and CORP same-origin |
| CSP | `default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; upgrade-insecure-requests` (PDFs get a variant that lets browser PDF viewers work) |
| Methods | Only GET and HEAD (others: 405) |
| Rate limits | 10 req/s per IP (burst 40) and 30 concurrent connections per IP on the site; 429 when exceeded |
| Other | `server_tokens off`, small request size and timeout limits, gzip for text assets, dotfiles never served (except `/.well-known/`) |
| Containers | `read_only: true` with tmpfs for writable paths, `cap_drop: [ALL]`, `no-new-privileges`, `mem_limit`, `cpus`, `pids_limit`, health checks, `restart: unless-stopped`, log rotation |

---

## Repository layout

```
fulcrum-assurance-site/
├── compose.yaml              # the three services, networks and volumes
├── .env.example              # production settings template (copy to .env)
├── .env.local.example        # local full-stack preview on 127.0.0.1
├── .dockerignore / .gitignore
├── site/                     # the website (static files)
│   ├── index.html  services.html  resources.html  about.html  manifesto.html  404.html
│   ├── favicon.svg  robots.txt
│   ├── .well-known/security.txt
│   └── assets/
│       ├── css/site.css      # the only stylesheet
│       └── img/              # logo, badges, mascot (SVG); hero.jpg goes here
├── web/                      # static-file container: Dockerfile, nginx.conf, default.conf
├── proxy/                    # reverse proxy: Dockerfile, nginx.conf, snippets/, templates/, entrypoint.d/
├── certbot/                  # certificate container: Dockerfile, certbot-loop.sh, install-cert.sh, selfsigned.py
└── tools/make_badges.py      # regenerates the three team badges (rename or recolour them)
```

---

## Local preview

### Option A: just the pages (no containers)

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
# open http://127.0.0.1:8000/
```

Links use root-relative paths (`/assets/...`), so open the site through a server like
this, not by double-clicking the HTML files. The styled 404 page and security headers
only apply in the container stack.

### Option B: the full stack, bound to 127.0.0.1 only

```sh
cp .env.local.example .env.local
docker compose --env-file .env.local up -d --build     # or: podman compose --env-file .env.local up -d --build
docker compose --env-file .env.local ps                # wait until all three are "healthy"
```

Then open **https://localhost:8443/** and accept the self-signed certificate warning.
(`http://localhost:8080/` redirects to `https://localhost/` on port 443, which is not
bound locally, so go to 8443 directly.)

Useful checks:

```sh
curl -skI https://localhost:8443/ | sed -n '1,20p'                 # headers
curl -sk  https://localhost:8443/nope -o /dev/null -w '%{http_code}\n'   # 404
docker compose --env-file .env.local exec proxy nginx -t
docker compose --env-file .env.local run --rm --no-deps web nginx -t
docker compose --env-file .env.local down                          # stop
```

If `docker` says `permission denied ... docker.sock`, your user cannot reach the Docker
daemon. Use `sudo docker ...`, rootless Docker, or Podman. Adding yourself to the
`docker` group works too, but that group is root-equivalent.

---

## Production deployment (Linux host)

Requirements: a Linux server with a public IP, Docker Engine with the Compose plugin
(v2), or Podman 4+ with `podman compose` / podman-compose.

### 1. DNS

Point both names at the server:

| Name | Type | Value |
|------|------|-------|
| `fulcrumassurance.com` | A (and AAAA if the server has IPv6) | server IP |
| `www.fulcrumassurance.com` | A (and AAAA) | server IP |
| `fulcrumassurance.com` | CAA (recommended) | `0 issue "letsencrypt.org"` |

Only publish an AAAA record if port 80 is actually reachable over IPv6: Let's Encrypt
prefers IPv6 when an AAAA record exists. Check with `dig +short A fulcrumassurance.com`
and `dig +short AAAA fulcrumassurance.com`.

### 2. Firewall

Allow inbound 80/tcp and 443/tcp (and SSH, ideally from your own IP only). Deny the rest.

```sh
# ufw
sudo ufw default deny incoming
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable

# or firewalld
sudo firewall-cmd --permanent --add-service=http --add-service=https
sudo firewall-cmd --reload
```

Docker writes its own iptables rules for published ports, which bypass ufw. That's fine
here because only 80 and 443 are published. Don't publish any other port.

### 3. Configure

```sh
cp .env.example .env
$EDITOR .env        # set LETSENCRYPT_EMAIL; keep LETSENCRYPT_STAGING=1 for the first run
```

### 4. First start and first certificate

Before Let's Encrypt has issued anything, certbot writes a temporary **self-signed**
certificate so nginx can start (bootstrap). The proxy waits for that (health check), then
serves the ACME challenge on port 80. About 30 seconds later certbot requests the real
certificate, and the proxy reloads automatically.

```sh
docker compose up -d --build
docker compose ps                              # all three "healthy"
docker compose logs -f certbot                 # watch issuance (Ctrl-C to stop following)
```

1. With `LETSENCRYPT_STAGING=1` you should see a staging certificate issued
   (`curl -kvI https://fulcrumassurance.com/ 2>&1 | grep -i issuer` shows a STAGING issuer).
2. Switch to production: set `LETSENCRYPT_STAGING=0` in `.env`, then
   `docker compose up -d certbot`. The loop notices the staging certificate and replaces it.
3. Within about a minute: `docker compose logs proxy | grep cert-watch` shows
   `certificate changed, nginx reloaded`.

If issuance fails, certbot retries hourly. That keeps it well under Let's Encrypt's
failed-validation limit. Check DNS, the firewall and `docker compose logs proxy`, then
`docker compose restart certbot` to retry immediately.

### 5. Verify

```sh
curl -sI http://fulcrumassurance.com/            # 301 to https
curl -sI https://www.fulcrumassurance.com/       # 301 to the apex
curl -sI https://fulcrumassurance.com/           # 200 with the security headers
openssl s_client -connect fulcrumassurance.com:443 -servername fulcrumassurance.com -tls1_1 </dev/null  # must fail
```

Then run https://securityheaders.com/ and https://www.ssllabs.com/ssltest/ (target: A+ on both).

### 6. Renewal

Automatic. certbot checks every 12 hours, renews when due, and the proxy reloads itself.

```sh
docker compose exec certbot certbot certificates                     # expiry dates
docker compose exec certbot certbot renew --dry-run --webroot -w /var/www/certbot
docker compose logs --since 24h certbot
```

Back up the `letsencrypt` volume (account key and certificates) occasionally:

```sh
docker run --rm -v fulcrum-assurance_letsencrypt:/data:ro -v "$PWD":/backup alpine \
  tar czf /backup/letsencrypt-backup.tgz -C /data .
```

### 7. Updating

- **Content:** edit files in `site/`, then `docker compose up -d --build web`.
- **Badges:** edit `BADGES` in `tools/make_badges.py`, run `python3 tools/make_badges.py`, rebuild `web`.
- **Base images:** `NGINX_VERSION` and `CERTBOT_VERSION` in `.env` are pinned. Before
  deploying, check for newer patch releases
  ([nginx-unprivileged tags](https://hub.docker.com/r/nginxinc/nginx-unprivileged/tags),
  [certbot tags](https://hub.docker.com/r/certbot/certbot/tags)), bump the values, then
  `docker compose build --pull && docker compose up -d`. For stricter pinning, append a
  digest in the Dockerfiles' `FROM` lines (`...-alpine@sha256:...`).

### Podman notes

- `podman compose up -d --build` (or `podman-compose`) uses the same `compose.yaml`.
- Rootless Podman can't bind ports below 1024 by default. Either run it rootful, or allow
  it with `sudo sysctl net.ipv4.ip_unprivileged_port_start=80` (persist the setting in
  `/etc/sysctl.d/`).
- Rate limiting needs real client IPs. Podman 5's default `pasta` network keeps them.
  With `slirp4netns`, use `port_handler=slirp4netns`.
- There are no bind mounts (content and config are baked into images, data is in named
  volumes), so no SELinux `:z`/`:Z` labels are needed.

### Client IP note (Docker and IPv6)

Per-IP rate limits only work if nginx sees real client addresses. Rootful Docker keeps
them for IPv4. If you serve IPv6 and `docker compose logs proxy` shows a gateway address
(such as `172.x.0.1`) for IPv6 visitors, they share one rate-limit bucket. Enable IPv6
on the `frontend` network (Docker docs, "Use IPv6 networking"), or raise the limits.

---

## Security notes

- **HSTS** includes subdomains: every `*.fulcrumassurance.com` host must serve HTTPS.
  `preload` is left out on purpose. Adding it and submitting to hstspreload.org is hard
  to undo. Decide once all subdomains are HTTPS for good.
- **CSP:** the site has no scripts and no inline styles. If you ever add JavaScript, put
  it in a file under `/assets/` and add `script-src 'self'`. Never use inline scripts or
  `style="..."` attributes. Adding a contact form means changing `form-action`.
- **Email:** the address is shown as `contact(at)fulcrumassurance.com` with no `mailto:`
  link, to slow down harvesting bots.
- **security.txt** (RFC 9116) is at `/.well-known/security.txt`. Renew `Expires` before
  it passes.

---

## Content and wording rules

Read these before editing copy.

- **Forensics:** offer it only as part of incident response ("incident response and
  breach forensics: find out what happened, contain it, recover"). In Texas, offering
  forensics for legal proceedings or workplace-conduct matters may require a private
  investigations license the company doesn't hold. Don't add copy that frames the
  service around courts, lawsuits, testimony or employee conduct.
- **No vCISO / fractional CISO** services and **no store**: don't mention either.
- **No registered-trademark symbol** (the circled R) anywhere. The company has no registered marks, and using it on an unregistered mark is unlawful in the US. Use plain names (™ at most).
- **Claims:** no certifications, clients, publications, press or awards unless they're
  real and current. The dashboard on the home page is labelled **Sample report** and
  **Illustrative data**. Keep it that way.
- **"Veteran Owned"** (or similar): an HTML comment in every page footer marks the spot.
  Add the line only if it's true and verifiable.

---

## Replacing placeholders

Find everything that still needs a decision:

```sh
grep -rn --include='*.html' --include='*.txt' --include='*.example' -e 'PLACEHOLDER' -e '\[PHONE\]' -e '\[ADDRESS\]' -e '555' .
```

The header and footer are repeated in each page (there is no build step), so replace
across all pages at once. For example:

```sh
sed -i 's/\[PHONE\]/(512) 000-0000/g; s/tel:+15555550100/tel:+15120000000/g' site/*.html
sed -i 's/\[ADDRESS\]/123 Example St, Austin, TX 78701/g' site/*.html   # note: the text is followed by ", Texas"
```

Check the result in a browser before deploying. The placeholder tel: number
`+1-555-555-0100` is a reserved fictional number.

---

## Placeholder checklist

- [ ] **[PHONE]**: footer of all six pages, the About contact block, and the home page "Call: [PHONE]" button. Also the `tel:+15555550100` links.
- [ ] **[ADDRESS]**: footer of all six pages and the About contact block (rendered as "[ADDRESS], Texas").
- [ ] **contact(at)fulcrumassurance.com**: confirm the mailbox exists.
- [ ] **security.txt**: confirm `security@fulcrumassurance.com` exists and is monitored; renew `Expires` (now 2027-11-30); optionally add a PGP key.
- [ ] **Capability statement PDF**: add `site/assets/docs/fulcrum-assurance-capability-statement.pdf` (the home page button links there; it's a 404 until then).
- [ ] **Hero photo**: add a licensed, ideally already-blurred office/SOC photo as `site/assets/img/hero.jpg` (about 2400x500, under ~300 KB). Until then the banner shows a navy gradient with a fine grid.
- [ ] **LETSENCRYPT_EMAIL** in `.env`.
- [ ] **Flagship offering names** (home page, dark band): "Offensive Assessments", "Threat Detection & Response", "Incident Response & Breach Forensics". Rename freely.
- [ ] **About page**: founder bio, team, and only certifications actually held.
- [ ] **Services page**: stub text. Expand scope and deliverables for each service.
- [ ] **Resources page**: says "Nothing is published here yet". Add real guides, research and tools.
- [ ] **Manifesto**: drafted from the company ethos. Review and rewrite in the owner's voice.
- [ ] **Veteran-owned line**: comment slot in the footer. Add only if true.
- [ ] **Sample dashboard numbers** (home page): illustrative. Keep the "Sample report" label if you change them.
- [ ] **Base image versions**: confirm `NGINX_VERSION` / `CERTBOT_VERSION` are the current patch releases.
