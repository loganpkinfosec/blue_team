# Deploying the Linux EDR with Ansible

`Deploy_Linux_EDR.yml` does the following on each host in the inventory, one host at a time. It stops the
rollout at the first host that fails.

1. **Checks the host.** It must be x86_64 and use apt, and its kernel must load unsigned modules (no
   Secure Boot lockdown).
   It also points `gaia` (the SIEM) at 10.230.10.171 in `/etc/hosts`, adding the line once or rewriting
   an existing gaia line.
2. **Installs the build tools.** These are `gcc`, `make` and `linux-headers-<running kernel>`. It also
   installs `libssl-dev` and `pkg-config` when kp_ship is deployed.
3. **Builds kp.ko.** It copies the sources to `/usr/local/src/linux_edr` and builds kp.ko there against
   the running kernel. A module has to be built for the exact kernel it loads into.
4. **Installs and loads kp.ko.** It installs `/lib/modules/<kernel>/extra/kp.ko` and loads it. kp is
   reloaded only when kp.ko or its parameters changed. By default it is **not** loaded at boot, so if
   kp.ko crashes a host, a reboot brings the host back up without it. `-e edr_load_at_boot=true` loads
   it at every boot as well; running again without that flag turns boot loading back off.
5. **Deploys kp_ship, if `edr_webhook_uri` is set.** It builds kp_ship, runs it as the `kp_ship` service
   (root, with only CAP_SYSLOG), and waits for it to connect to the SIEM.

`Remove_Linux_EDR.yml` undoes all of this. It leaves the build tools and headers installed.

## Before the first run

kp.c builds on Linux 6.8 (Ubuntu 24.04) and newer, up to 7.2. Its compatibility block covers the APIs
that changed in between. Check what the hosts run:

```bash
sudo -iu ansibleuser
cd /opt/ansible
ansible all -i inventory --vault-password-file secrets/vault_password_Sensors.txt \
  -m ansible.builtin.shell -a 'uname -r; cat /sys/kernel/security/lockdown'
```

## Run it

Run `deploy_edr.sh` on the Ansible qube, as yourself; it uses sudo. Give it the SIEM webhook's URI,
which must be a webhook with transport "websocket":

```bash
~/behemoth/linux_edr/ansible/deploy_edr.sh 'wss://gaia:8080/hook/<token>'   # kp.ko and kp_ship
~/behemoth/linux_edr/ansible/deploy_edr.sh                                  # kp.ko only
```

The script does the following:

- It copies linux_edr to `/opt/ansible/playbooks/linux_edr`. `/home/user` is 0700, and the inventory's
  SSH key belongs to ansibleuser.
- It writes the URI to `webhook.yml` in that copy, so the token isn't on a command line or in sudo's
  log.
- It copies the SIEM's self-signed certificate, `gaia.crt`, in as `files/siem_ca.crt`.
- It runs the playbook there as ansibleuser on every sensor.

To deploy to one sensor first, comment out the `# all sensors` command and uncomment the Houston one
below it. The inventory spells that host `sensor-huston.meneses.law`. To load kp at every boot as well,
add `-e edr_load_at_boot=true` to the command.

`--check` doesn't work with this playbook, because nothing is built in check mode.

## Settings

Pass these with `-e` on the ansible-playbook command.

| Variable | Default | Meaning |
|---|---|---|
| `edr_module_params` | `{}` | kp's parameters, e.g. `{"comm": "sshd"}`. Only `comm`, `exec_wait_us` and `argv_max` are allowed. Empty means kp.c's defaults, which log read/write/mmap for `cat`. |
| `edr_webhook_uri` | `""` | The SIEM's WebSocket webhook. Empty leaves kp_ship as it is on the host. |
| `edr_webhook_ca` | `""` | The CA file on the controller, relative to `files/`. Empty uses the host's CA store. |
| `edr_load_at_boot` | `false` | `true` also loads kp at every boot (`/etc/modules-load.d/kp.conf`). `false` removes that file. |
| `edr_gaia_ip` | `10.230.10.171` | The address written for `gaia` in `/etc/hosts`. |
| `edr_serial` | `1` | How many hosts are deployed at once. |

## Things to know

- **Reboots:** by default kp is unloaded after any reboot, and the EDR records nothing until you run the
  playbook again. With `edr_load_at_boot=true` it comes back after a reboot, but not after a kernel
  upgrade: the new kernel has no kp.ko until the playbook builds one, so kp fails to load and the boot
  continues without it. kp_ship always starts at boot. It's an ordinary userspace service, so it can't
  crash the kernel; it waits until kp is loaded.
- **Reloads:** a reload (new kp.ko or new parameters) gives every process a new uuid.
- **Logs on a host:**
  - `sudo journalctl -u kp_ship -f` shows the shipper's log.
  - `sudo dmesg | grep '{"event"'` shows kp's lines.
  - `cat /sys/module/kp/parameters/*` shows kp's parameters.
- **Removal:** after a deploy has copied the folder to /opt, run this:

  ```bash
  sudo -u ansibleuser -H bash -c 'cd /opt/ansible && ansible-playbook -i inventory \
    --vault-password-file secrets/vault_password_Sensors.txt playbooks/linux_edr/ansible/Remove_Linux_EDR.yml'
  ```
