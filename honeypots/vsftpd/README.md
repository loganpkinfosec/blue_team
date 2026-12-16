# vsftpd 2.3.4 honeypot

A deliberately backdoored FTP server (CVE-2011-2523) in Docker, plus a monitor on
the host that sends the attacker's source IP and commands to a webhook.

> **Warning:** anyone who reaches it gets root inside the container. Deploy it only
> on a dedicated, isolated host that you own and can rebuild.

Status: the detection logic has been tested with stubbed tools only. The playbook
has not yet been run against a real host.

## How it works

Connecting to port 21 with a username ending in `:)` opens a root shell on port 6200.

| Detector | Method | Catches |
|---|---|---|
| `ps` | Lists container processes and removes the lines in `files/baseline.txt` | The backdoor shell and longer-running commands |
| `wire` | `tshark` capture of port 6200 | Every line typed into the shell, including `id` and `echo` |

The image is `clintmint/vsftpd-2.3.4`, a third-party build pinned by digest
(`vulhub/vsftpd:2.3.4` does not exist).

## Requirements

- **Controller:** Ansible and the Docker collection:
  `ansible-galaxy collection install community.docker`
- **Target:** Debian or Ubuntu, SSH access with sudo, ports 21 and 6200 free.
  The playbook installs `docker.io`, so use a host without Docker CE.

## Deploy

1. Add your host to `inventory.ini`:

   ```ini
   [honeypots]
   hp1 ansible_host=192.0.2.10 ansible_user=admin
   ```

2. Store the webhook URL in an encrypted file (git ignores `vault.yml`):

   ```bash
   ansible-vault create vault.yml
   # contents:
   # webhook_url: "https://example.com/your-webhook"
   ```

3. Run the playbook:

   ```bash
   ansible-playbook -i inventory.ini site.yml -K -e @vault.yml --ask-vault-pass
   ```

Pass `-e @vault.yml` on **every** run. Without it the webhook is cleared and
events are only logged locally.

4. Allow inbound TCP 21 and 6200 in your network or cloud firewall.

## Test

From a different machine:

```bash
printf 'USER a:)\r\nPASS a\r\n' | nc -w3 HONEYPOT_IP 21
nc HONEYPOT_IP 6200
```

In the second session type `id`, then `sleep 5`, then `exit`. You should get
alerts from both detectors.

## Alerts

```json
{"src_ip":"203.0.113.7","command":"id","detector":"wire","host":"hp1","time":"2026-12-16T15:47:41Z"}
```

A `ps` alert with the command `sh` means the backdoor was used. One action can
produce an alert from each detector. Slack, Discord and Teams incoming webhooks
need a different JSON shape; change `alert()` in `files/monitor.sh`.

## Operate (on the honeypot host)

```bash
sudo tail -f /var/log/honeypot/events.jsonl        # all events
sudo systemctl status honeypot-monitor             # monitor health
sudo journalctl -u honeypot-monitor -f             # errors, webhook failures
sudo /usr/local/sbin/honeypot-monitor.sh baseline  # current process command lines
sudo iptables -vnL DOCKER-USER                     # egress block counters
sudo docker restart vsftpd-honeypot                # reset the running session
```

Restarting the container does not remove files an attacker wrote. To start clean:
`sudo docker rm -f vsftpd-honeypot`, then run the playbook again.

### Tuning

| Variable | Default | Meaning |
|---|---|---|
| `INTERVAL` | `0.2` | Seconds between `ps` checks |
| `MAX_PER_MIN` | `30` | Webhook posts per minute, per detector (the log keeps everything) |

Set them with `sudo systemctl edit honeypot-monitor`:

```ini
[Service]
Environment=INTERVAL=0.1
```

### False positives

If a harmless process alerts (for example your own `docker exec`), add its exact
command line to `files/baseline.txt` and run the playbook again.

## Remove

```bash
sudo systemctl disable --now honeypot-monitor
sudo docker rm -f vsftpd-honeypot
sudo docker network rm honeynet
sudo systemctl disable honeypot-firewall
sudo iptables -D DOCKER-USER -i br-honeypot -m conntrack --ctstate NEW -j DROP
sudo iptables -D INPUT -i br-honeypot -m conntrack --ctstate NEW -j DROP
sudo systemctl daemon-reload
```

## Limitations

- The container cannot open outbound connections, so reverse shells and downloads
  fail. You see the attempt but do not collect the second-stage file.
- `wire` sees only port 6200. Commands sent over another inbound channel are
  visible to `ps` only, and only if they run long enough to be sampled.
- A process that copies a baseline command line is filtered out by `ps`.
