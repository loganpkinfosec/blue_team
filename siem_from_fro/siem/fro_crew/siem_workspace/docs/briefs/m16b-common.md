# M16-B live test — standing rules (all crew)
The SIEM is UP (Fro restarted it 2026-12-17 ~10:13 on the M16 build): siemd :9443, siem-collector :9444, nginx front
door https://gaia:8080 (M14). nginx_log_uri is EMPTY (the user will set it) → the nginx log feed is off; nginx logs
"send() to syslog failed" for now — expected, ignore.
Hard rules:
- Do NOT start/stop/restart siemd, siem-collector, nginx or mongo. No docker.
- ZERO emails: never POST /api/notify/test; every webhook you create has email_on_alert false and alert_on_hit false;
  create no rules.
- Name every webhook you create "m16b-<crew>-<what>" so Fro can clean up; do not delete or edit anything you did not
  create; never touch other webhooks/events/alerts.
- Secrets: never print admin_key, mongo passwords, smtp.secret, or more than 6 chars of any token (yours included).
  Login: KEY=$(sed -n 's/^admin_key=//p' deploy/siemd.conf|head -1); printf '{"key":"%s"}' "$KEY" | curl -sk -c JAR
  -H 'X-SIEM-CSRF: 1' -H 'Content-Type: application/json' --data-binary @- https://gaia:8080/api/login; unset KEY.
  Keep cookie jars under /dev/shm/fro_crew/<you>-m16b/ and delete them at the end.
- Edit no repo files. If something is broken, report it with evidence; do not fix it in this task.
- Debrief: each check PASS/FAIL with evidence (status codes, counts), the ids (24-hex) of what you created.
