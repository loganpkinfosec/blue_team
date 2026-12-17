# Deploy the SIEM with Ansible

Installs the SIEM on one Debian 13 host: packages, program files, secrets, MongoDB and nginx in Docker, and the two
daemons (`siemd`, `siem-collector`) as systemd services. The new SIEM starts with an empty database. Nothing secret is
copied from this repository; passwords, the admin key and the TLS key are generated on the target.

## You need

On the controller (the machine you run Ansible on):
- `ansible-core` (`ansible-playbook`, `ansible-vault`). No Galaxy collections.
- GNU tar (the default on Linux; macOS has another tar).
- This repository.

On the target:
- Debian 13 on x86_64, with internet access for apt and Docker Hub.
- Python 3: `apt install python3`. For `--check` also `python3-apt`; without it, `--check` skips the packages (a real
  run installs it by itself).
- A user that logs in over SSH with a key and may use `sudo` with a password. Log in once by hand first, so the host
  key is known.
- Free TCP ports: 8080 on all addresses; 9443, 9444 and 27017 on 127.0.0.1.

Docker from a snap does not work, because it cannot mount `/opt/siem`. The playbook stops if it finds one and says how to
remove it, which deletes the containers and volumes of that Docker. Docker itself is installed by the playbook.

Do not deploy to a host that already runs this SIEM from another directory (`scripts/siem.sh`): the containers have the
same names. The playbook checks for this and stops.

## First deployment

Run everything from this directory (`deploy/ansible`).

1. Inventory: set the address and the login user.

       cp inventory.example.ini inventory.ini
       $EDITOR inventory.ini

2. Vault: this asks for a new vault password and opens an editor. No unencrypted copy stays behind.

       ansible-vault create group_vars/siem/vault.yml

   Enter the sudo password of that user (`vault.yml.example` shows what else can go in):

       ansible_become_password: "the password"

   Git ignores `vault.yml` and `inventory.ini`. Change the vault later with
   `ansible-vault edit group_vars/siem/vault.yml`.

   > **Keep `vault.yml` in this directory's `group_vars/siem/`, even if your inventory is somewhere else.** Settings in
   > a `group_vars/` next to an inventory elsewhere, or in its `[siem:vars]`, are **silently ignored** if
   > `group_vars/siem/main.yml` here also sets them (such as `siem_nginx_log_uri`): the run succeeds without them. The
   > reason is that Ansible ranks group variables next to the playbook above those of the inventory.
   >
   > To keep settings elsewhere, pass the file with `-e @/path/to/settings.yml`, which overrides everything. The file
   > may be vault-encrypted. Do not put secrets directly on the command line (`-e name=value`).

3. Settings: look through `group_vars/siem/main.yml`. The defaults give https://gaia:8080 in `/opt/siem`.
   `siem_root` must not be under `/home`, `/root`, `/tmp`, `/var/tmp` or `/run`.

4. Run it:

       ansible-playbook -i inventory.ini site.yml --ask-vault-pass

   `--vault-password-file FILE` works instead of `--ask-vault-pass`. With `--check` nothing is changed; on a fresh host
   most steps are then skipped, because they need the ones before them.

## Log in

- **Name:** every machine with a browser or a webhook sender must resolve `gaia` to the target, through DNS or a line in
  its own hosts file: `192.0.2.10 gaia` (use the target's address). The playbook adds the name only on the target, as a
  marked block in `/etc/hosts`.
- **Admin key:** it is the `admin_key=` line in `/opt/siem/deploy/siemd.conf` on the target. Ansible never prints it.
  Read it there:

      sudo grep '^admin_key=' /opt/siem/deploy/siemd.conf

- **Certificate:** it is self-signed. Import `/opt/siem/deploy/certs/gaia.crt` from the target into the browser, or
  accept the warning. It is valid for 825 days.

## What goes where (on the target)

| Path | What | Owner, mode |
|---|---|---|
| `/opt/siem` | program files | root, not writable by the daemons |
| `/opt/siem/bin` | `siemd`, `siem-collector`, compiled on the target | root |
| `/opt/siem/deploy/siemd.conf` | configuration with the admin key | siem, 0600 |
| `/opt/siem/deploy/.env` | Mongo passwords for Docker Compose | root, 0600 |
| `/opt/siem/deploy/certs/` | `gaia.crt`, `gaia.key` (these names stay, whatever the host name) | key: siem, 0600 |
| `/opt/siem/deploy/run/` | sockets | siem, 0700 |
| `/etc/systemd/system/` | `siemd.service`, `siem-collector.service` | root |
| Docker volume `deploy_mongo_data` | the database | Docker |

Containers: `siem-mongo` and `siem-nginx`. Back up the volume together with `.env` and `siemd.conf`.

On the target use systemd, not `scripts/siem.sh` or `scripts/setup_secrets.sh` (those are for a development checkout):

    systemctl status siemd siem-collector
    journalctl -u siemd -u siem-collector
    sudo docker logs siem-nginx

## Firewall (8080 allow-list)

Only the addresses in `siem_front_allow` may open port 8080 (`siem_front_port`). Everyone else is dropped without an
answer, over IPv4 and IPv6. The host itself always gets through. No other port is touched, SSH included. The default is
`["10.230.10.247"]`.

**Add addresses:** set the list in the inventory, under the `siem` group, and run the playbook again. Your list
replaces the default, so repeat every address that still needs access:

    siem:
      hosts:
        ...
      vars:
        siem_front_allow:
          - 10.230.10.247        # admin workstation
          - 192.0.2.0/24         # a network
          - "2001:db8::7"        # IPv6, in quotes

Machines that **send webhooks** to the SIEM use the same port, so they must be in the list as well. Addresses have to be
the ones the target sees (after NAT). Names and `/0` are refused. An empty list (`[]`) leaves only the host itself.

**Turn it off:** `siem_firewall_enabled: false` in the same place. The next run removes the rules and the service, and
everyone who reaches the host can then open the port.

**Look at it** (on the target):

    sudo iptables -S SIEM-FRONT
    sudo ip6tables -S SIEM-FRONT
    sudo iptables -S INPUT            # has one jump to SIEM-FRONT, for port 8080
    systemctl status siem-firewall

The rules come from `/opt/siem/bin/siem-firewall`, which `siem-firewall.service` runs at every boot. If another program
removed them (such as `iptables -F`), `sudo systemctl restart siem-firewall` or the next run of the playbook puts them
back.

- **ufw** keeps working for the other ports. For port 8080 only `siem_front_allow` counts.
- **firewalld** running: the playbook stops and says what to do.

## Start, stop and boot

`siem.target` is the whole SIEM: the containers (`siem-stack.service`, MongoDB and nginx), the two daemons (`siemd`,
`siem-collector`) and the firewall (`siem-firewall`). It is enabled, so all of it starts at every boot, even after a
`docker stop`. A daemon that exits or is killed is restarted after 2 seconds.

    sudo systemctl start siem.target
    sudo systemctl stop siem.target       # daemons and containers; the firewall stays
    sudo systemctl restart siem.target
    systemctl status siem.target siem-stack siemd siem-collector
    systemctl list-dependencies siem.target
    journalctl -u siemd -u siem-collector -u siem-stack

`stop` returns before everything is down; `systemctl status` shows when it is. It lasts until the next boot. To keep the SIEM off across reboots as well, also run
`sudo systemctl disable siem.target`. Running the playbook enables and starts everything again.

A daemon that fails 5 times within 60 seconds (for example because of a bad `siemd.conf`) is not started again.
Fix the cause, then:

    sudo systemctl reset-failed
    sudo systemctl start siem.target

## Upgrade or change a setting

Update the repository or `group_vars`, then run the same command again. Only what changed is touched, and a run with
nothing new reports `changed=0`. Secrets, the certificate and the database are never regenerated.

- If a run fails, fix the cause and run it again. It continues where it stopped and restarts the daemons if needed.
- Edit program files in the repository, not on the target. Every run **removes** files that are not in the repository
  from `server/`, `web/`, `scripts/`, `docs/`, `deploy/nginx/` and `deploy/mongo-init/`, and an upgrade overwrites the
  others. It does not touch `siemd.conf`, `.env`, `smtp.secret`, `certs/` and `run/` in that way.
- You may edit other lines of `siemd.conf` on the target; restart both daemons afterwards. Ansible manages only
  `base_url`, `notify_enabled` and, if you set them, `notify_default_to` and `nginx_log_uri`.

### Turn on the nginx log feed

The feed stores every request nginx serves as an event (`docs/nginx-log.md`). It needs a webhook token, which is a
secret, so it goes in the vault.

1. Generate a token: `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`
2. Run `ansible-vault edit group_vars/siem/vault.yml` and add:

       siem_nginx_log_uri: "https://gaia:8080/hook/<token>"

3. Run the playbook again.

At its next start, siemd creates a webhook named "nginx access log" for the token, if none has that token yet.

**Change the token:** generate a new one, replace it in the vault and run the playbook again. siemd then creates a new
webhook. The old one stays and its token still accepts events, so delete it in the UI if you no longer want it.

**Turn the feed off:** an empty variable means "not managed", so running the playbook with it does not turn the
feed off.

1. Remove `siem_nginx_log_uri` from the vault (or set it to `""`). Otherwise the next run turns the feed on again.
2. On the target, empty the line in `siemd.conf` and restart both daemons:

       sudo sed -i 's/^nginx_log_uri=.*/nginx_log_uri=/' /opt/siem/deploy/siemd.conf
       sudo systemctl restart siemd siem-collector

3. The webhook stays. Delete it in the UI if you no longer want it.

### Turn on email

1. On the target, create `/opt/siem/deploy/smtp.secret` with a `user=` line and a `pass=` line, owner `siem`, mode 0600.
2. In `group_vars/siem/main.yml`, set `siem_notify_enabled: true` and `siem_notify_default_to` (the address that gets
   the emails of rules without their own recipient). The playbook stops if the address is missing.
3. Run the playbook again.

### Change the name

The certificate is only generated when there is none, so after changing `siem_hostname` the playbook stops at "Check
that the certificate is for siem_hostname", before it changes anything in `siem_root`. Remove the old certificate and
its key on the target (both, otherwise the playbook stops again) and run it again:

    sudo rm /opt/siem/deploy/certs/gaia.crt /opt/siem/deploy/certs/gaia.key

This is also how to renew the certificate. Browsers must then import the new one.
