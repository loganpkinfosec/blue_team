# Turning on the OPNsense allowlist

Clients can then only reach IPs that the domains in `allowlist.txt` resolved to.
Nothing is blocked until step 7. Needs OPNsense 25.7 or later.

Run the commands on the resolver, from this folder.

## 1. Create the alias
**Firewall > Aliases > +**

- Name: `dns_allow`
- Type: `External (advanced)`
- Expire: `86400` (cleans up if the resolver dies)

Don't use it in a rule yet.

## 2. Create the API key
**System > Access > Users**

1. Add a user just for this.
2. Give it one privilege: `Diagnostics: PF Table IP addresses`.
3. Click the ticket button on that user. It downloads a file with the key and
   secret. Keep it safe, you only get it once.

Check the key works (it should print `"rows":[]`):

    curl -k -u 'KEY:SECRET' -H 'Content-Type: application/json' \
      -d '{"rowCount":-1}' https://FIREWALL/api/firewall/alias_util/list/dns_allow

## 3. Fill in .env
The existing `.env` (SIEM settings) is only inside the zip. Get it out first:

    unzip -n ../unbound.zip unbound_content/.env -d ..

Then add these lines to it:

    OPNSENSE_URL=https://FIREWALL
    OPNSENSE_KEY=KEY
    OPNSENSE_SECRET=SECRET

No `/` at the end of the URL. Keep `.env` out of git.

## 4. Trust the firewall's certificate
Only if OPNsense uses a self-signed certificate (the default). Do this from a
network you trust, because it accepts whatever certificate it is shown:

    openssl s_client -connect FIREWALL:443 </dev/null 2>/dev/null | openssl x509 > tls/opnsense.pem

Repeat this if the firewall's certificate is ever replaced.

## 5. Choose the domains
Edit `allowlist.txt`, one domain per line. Subdomains are included.

## 6. Start it and watch
    docker compose up -d --build
    docker logs -f unbound-dot

Look up an allowed domain from a client. Within a few seconds the log shows:

    add 142.250.72.14 www.google.com

The same IP should be in **Firewall > Diagnostics > Aliases > dns_allow**.
Leave it like this for a few days and add any domains that are missing.

## 7. Enforce it
Start with one VLAN. On that interface, put these rules in this order:

| # | Action | Destination | Port |
|---|---|---|---|
| 1 | Pass | the resolver | 53 TCP/UDP, 853 TCP |
| 2 | Pass | internal networks they need | as needed |
| 3 | Pass | `dns_allow` | any |
| 4 | **Block**, IPv4+IPv6, log on | any | any |

- Disable any older "allow any" rule on that interface, or nothing is blocked.
- Use Block, not Reject. Block lets a client retry while its IP is being added.
- If the resolver is on this VLAN, first add a pass rule for it to reach
  1.1.1.2, 1.0.0.2 and 9.9.9.9 on port 853, the SIEM webhook and the firewall.

See what is being blocked in **Firewall > Log Files > Live View**.

## Turning it off
1. Disable rule 4 and re-enable the old "allow any" rule.
2. Empty `OPNSENSE_URL=` in `.env` and run `docker compose up -d`.

## If something is wrong
Check `docker logs unbound-dot` for lines starting with `opnsense:`

| Message | Fix |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` | Redo step 4 |
| `HTTP Error 401` or `403` | Wrong key or secret, or missing privilege (step 2) |
| `nonexistent alias` | Alias name doesn't match (step 1) |
| `timed out` | The resolver can't reach the firewall. It retries every minute |
| No `add` lines at all | `OPNSENSE_URL` is empty, or the domain isn't in `allowlist.txt` |

- The first connection to a new IP can take 1-3 seconds. That is expected.
- Don't add IPs to `dns_allow` by hand, they get removed. Use another alias.
- A domain you remove can stay open for about another hour.
