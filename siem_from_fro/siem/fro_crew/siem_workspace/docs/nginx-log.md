# nginx access logs into the SIEM (M16 D72)

nginx (`siem-nginx`) can send its own access log to the SIEM. Each request through the front door becomes one
event, stored like any other webhook event: you can search it, write rules for it, and so on. You choose the webhook
URI yourself. The URI format is the usual one, `https://gaia:8080/hook/<token>`.

How it works: nginx sends one JSON line per request to a unix datagram socket. siem-collector listens on that socket
and stores the line through the same path as `POST /hook/<token>`. The lines never go back through nginx, so they
cannot loop. The webhook token never appears in the logs: every `/hook` path is logged as `/hook/...`. nginx's
error log is not sent, because it carries full tokens (D47).

The feature is off by default: `nginx_log_uri` is empty in `deploy/siemd.conf`.

## Turn it on

Run everything from the workspace root (the directory that holds `deploy/` and `scripts/`).

1. **Make a token** (32 random bytes, base64url, 43 characters):

   ```sh
   openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
   ```

   Treat the token as a secret, like a password: anyone who has it can write events.
   Use a new token for a dedicated webhook. If `nginx_log_uri` names the token of a webhook that already exists,
   siemd reuses that webhook unchanged, including its `alert_on_hit` and `email_on_alert` settings: every request
   nginx serves then counts as a hit on it, and could raise an alert or send email. You can still paste a URI you
   made into the UI's "Custom URI (optional)" field when you create a webhook (turn alerts and email off for it).
   The UI and siemd apply the same rules:
   - 43 characters from `A–Z a–z 0–9 - _`;
   - the last character is one of `AEIMQUYcgkosw048`;
   - at least 16 different characters.

   The `openssl` command always gives you a token that passes.

2. **Tell siemd and the collector the URI.** Add this line to `deploy/siemd.conf` (both daemons read that file):

   ```
   nginx_log_uri=https://gaia:8080/hook/<token>
   ```

   A bare `<token>` works too, and so does a `wss://gaia:8080/hook/<token>` URI. Anything after the token (a query,
   a fragment, or another `/`) is a config error, and siemd refuses to start.

   The token in this line is a secret. `deploy/siemd.conf` must stay mode 0600, owned by the user that runs the
   SIEM (`chmod 600 deploy/siemd.conf`), and must never be committed or pasted anywhere.

   Optional keys, shown with their defaults:

   ```
   nginx_log_socket=deploy/run/nginxlog/nginx.sock
   nginx_log_uids=101
   nginx_log_max_per_sec=2000
   ```

   - `nginx_log_uids`: a comma list of 1–8 uids. Datagrams from any other uid are dropped.
   - `nginx_log_max_per_sec`: lines over the cap are dropped and counted.
   - Each line may be at most 64 KiB; longer datagrams are dropped and counted.

3. **Create the socket directory before nginx starts.** It must be owned by the user that runs siem-collector:

   ```sh
   mkdir -p deploy/run/nginxlog
   ```

   The compose file mounts it with `create_host_path: false`, so `docker compose up` fails if the directory is
   missing. Without that setting, Docker would create the directory owned by root, and the collector could not make
   its socket there.

4. **Restart the stack.** This restarts siemd and the collector, and it recreates nginx with the new mount:

   ```sh
   scripts/siem.sh stop
   scripts/siem.sh start
   docker exec siem-nginx nginx -t
   ```

   `scripts/siem.sh start` starts siemd, then the collector (which creates `deploy/run/nginxlog/nginx.sock`), and
   then nginx with `docker compose up -d`. Compose recreates the nginx container because its service definition
   changed. If nginx was already recreated by hand, a plain start is enough. To force a recreate, run:

   ```sh
   docker compose -f deploy/docker-compose.yml --profile proxy up -d --force-recreate nginx
   ```

   `nginx -t` must print `syntax is ok` and `test is successful`.

   At startup, siemd checks for a webhook with your token. If none exists, it creates one named
   **"nginx access log"**:
   - category `service`, transport POST;
   - no alert on hit, no email;
   - shown with the neutral "custom" label in the webhook list.

   If a webhook with that token already exists, siemd leaves it as it is, including its alert and email settings.
   See step 1: use a dedicated webhook.

5. **Check the nginx worker uid.** It must be listed in `nginx_log_uids`. In the pinned official `nginx:1.30.6-alpine`
   image, the workers run as user `nginx`, uid 101:

   ```sh
   docker exec siem-nginx id nginx            # expect uid=101(nginx)
   ```

   If you run Docker rootless or with user-namespace remapping, the collector sees the uid as it is mapped on the
   host (for example 100100), not 101. Put that mapped number in `nginx_log_uids` and restart (step 4).

   **The uid filter is not the only guard.** On this host, uid 101 is also the `avahi` system user, so the uid check
   alone would accept datagrams from avahi (or anything else running as uid 101). What stops such a process is the
   path: the socket sits under `/home/user/...`, and `/home/user` is mode 0700, so no other host user can reach it.
   Keep `/home/user` at 0700 (the directories below it may be 0755); do not loosen it with `chmod o+x`. Check it with
   `stat -c '%a %U' /home/user` (expect `700 user`). The nginx container reaches the socket only through its bind
   mount, which does not need those parent directories.

6. **Check it works.** Load the UI once, then search the `service` category, or open the "nginx access log"
   webhook's Events. A new event should be there. If nothing arrives, look at:
   - `deploy/run/collector.log` for drop counters, logged at most once a minute;
   - `docker logs siem-nginx` for syslog `connect()` errors, which mean the socket is missing or not writable.

## What an event looks like

The stored body is the JSON object nginx wrote. The values below are made up:

```json
{"source":"nginx","time":"2026-12-17T10:02:11+00:00","msec":1797501731.412,"remote_addr":"10.0.0.7",
 "method":"POST","uri":"/hook/...","protocol":"HTTP/1.1","status":200,"bytes_sent":11,
 "request_length":512,"request_time":0.004,"upstream_status":"200","upstream_time":"0.003",
 "host":"gaia","server_port":"8080","user_agent":"curl/8.5.0","ssl_protocol":"TLSv1.3"}
```

- `status`, `msec`, `bytes_sent`, `request_length` and `request_time` are numbers.
- `upstream_status` and `upstream_time` are strings. They are `""` when there was no upstream (for example a 429
  from nginx itself), and they can hold a list such as `"502, 200"` when nginx retried.
- `uri` is the raw request URI (path and query) for everything except `/hook`, `/hook/...` and `/hook?...`, which
  are always `"/hook/..."`.
- The event's source IP is `unix:nginx`. The client's address is in `remote_addr`.

Volume: every request through nginx becomes one event. That includes the UI's own polling, and each webhook POST
also produces its normal event, so the count roughly doubles. `nginx_log_max_per_sec` caps the rate.

## Turn it off

1. Remove the `nginx_log_uri=` line from `deploy/siemd.conf`, or leave it empty.
2. Restart the stack (`scripts/siem.sh stop`, then `scripts/siem.sh start`). The collector listener is then off.

That is all you need to do:
- nginx keeps trying the socket and drops the lines when nobody listens. It may write `connect() failed` errors to
  `docker logs siem-nginx`, but it keeps serving;
- the "nginx access log" webhook and its events stay until you delete them in the UI.

To also stop nginx from trying, remove both `access_log syslog:...` lines from `deploy/nginx/nginx.conf` and recreate
nginx (step 4). If you delete the webhook while `nginx_log_uri` is still set, the collector drops the lines (and
counts them) until the next restart, when siemd creates the webhook again.
