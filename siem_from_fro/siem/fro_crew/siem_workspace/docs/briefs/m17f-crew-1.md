# M17-F crew-1 — restart after an aborted run (siem_services only)
Standing rules: docs/briefs/m17-common.md. File: deploy/ansible/roles/siem_services/** only.
Gap (you and crew-3 both flagged it): if a run changes files/binaries/siemd.conf and aborts before handlers, the next
run is changed=0 and the daemons keep the old code/config. Fix in siem_services: compare each unit's
ActiveEnterTimestampMonotonic / ExecMainStartTimestamp (systemctl show) with the mtime of {{siem_root}}/bin/<binary>,
deploy/siemd.conf, web/schemas (siemd reloads those itself; skip) and deploy/certs/gaia.{crt,key}; if any is newer
than the start, restart (collector then siemd). Must stay changed=0 on a clean 2nd run, and must not restart a unit
that is not yet started (first run: start, not restart). Keep `--check` working. Do not lose `flush_handlers` order.
Also: the live siem-mongo was reached by your sandbox daemons once — make sure any future local test uses a dead port.
crew-2 is running the end-to-end test on a Debian 13 container right now; do not touch its files. Debrief: diff summary + how you tested.
