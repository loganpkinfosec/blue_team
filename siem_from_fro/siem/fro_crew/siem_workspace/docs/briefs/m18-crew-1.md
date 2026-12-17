# M18 — crew-1: 8080 allow-list firewall + Docker preflight (deploy/ansible)

Read PLAN.md sections M17 and M18 (D74, D75) first. The user is deploying this playbook to a real Ubuntu/Debian host
right now from this workspace: keep the tree runnable at every save (write new files completely, edit site.yml last).

## A. New role roles/siem_firewall (you own it)
- Goal (user decision D74): only addresses in siem_front_allow may open TCP siem_front_port (8080); drop all others,
  IPv4 and IPv6. Loopback (-i lo) always accepted. Do not touch any other port, policy or chain (SSH must never be at risk).
- nginx runs with network_mode: host, so the rules go on INPUT. Use a dedicated chain SIEM-FRONT:
  INPUT gets exactly one jump `-p tcp --dport <port> -j SIEM-FRONT` (inserted at position 1, added only if missing);
  SIEM-FRONT is flushed and rebuilt: -i lo ACCEPT; one ACCEPT per source (-s ip/cidr); final DROP. Same for ip6tables
  (allow entries that are IPv6 go there; IPv6 chain ends in DROP; lo accepted).
- Persistence across reboot: a script {{ siem_root }}/bin/siem-firewall (root-owned 0755, template) that applies the
  above idempotently, and a oneshot systemd unit siem-firewall.service (RemainAfterExit=yes, After=network-pre.target
  or similar, WantedBy=multi-user.target, before nginx/docker matters little since nginx is a container: just make it
  run at boot). ExecStop removes the jump + chain. Do NOT install iptables-persistent/netfilter-persistent.
- Install the iptables package if missing (Debian/Ubuntu: iptables; works with the nft backend).
- If ufw is active or firewalld is running, do not fight it: fail with a clear message explaining what to do
  (or, if trivially safe, just note it) — your call, document it.
- Variables in roles/siem_firewall/defaults/main.yml (role defaults so inventory/[siem:vars] can override; mind the
  group_vars precedence trap in README): siem_firewall_enabled: true, siem_front_allow: ["10.230.10.247"].
  Validate each entry with ansible.utils? NO — ansible.builtin only: use the ipaddr-free approach (regex or
  `ansible.builtin` filters) and fail on garbage. siem_firewall_enabled: false removes our chain/jump/unit.
- Changed-ness: report changed only when rules actually change (compare script output / iptables -S SIEM-FRONT),
  second run changed=0. --check must not fail.
- Order in site.yml: right after siem_deps (so the filter is up before nginx listens).

## B. roles/siem_deps preflight (D75)
- Early (before installing anything): print ansible_distribution + version. If `snap list docker` shows docker, or
  /snap/bin/docker exists: fail with "snap Docker cannot bind-mount {{ siem_root }}; remove it: sudo snap remove --purge
  docker (deletes its containers and volumes), then sudo systemctl restart docker.socket docker.service, then re-run".
- After "Enable and start Docker": check `docker info` (or the socket) answers. If not, restart docker.socket and
  docker.service once and re-check; if still dead, fail clearly. Must stay changed=0 on a healthy host, --check safe.

## C. README.md: short "Firewall (8080 allow-list)" section: what it does, how to add IPs (inventory example in YAML
   under the siem group), how to disable, how to inspect (iptables -S SIEM-FRONT). Mention the snap Docker check.

## Constraints
- ansible.builtin only, no_log where secrets appear (none expected here), idempotent, lint clean (ansible-lint 0/0).
- No docker on your side. Never touch the live firewall of THIS host (no iptables on the host as real root).
  To test the script, use a throwaway network namespace: `unshare -rn` (user+net ns) and run it there with iptables
  (if iptables refuses in an unprivileged ns, say so and test via syntax/rendering only).
- Files: you own roles/siem_firewall/**, roles/siem_deps/**, site.yml (roles list only), README.md (new section).

## Done =
lint 0/0; syntax-check ok; template rendered for sample vars (v4 + v6 entries) and reviewed; script tested in a netns
(rules shown, re-run idempotent, disable path removes everything) or the reason it could not be; debrief with file list,
exact rules produced for the default list, and anything you could not test.
