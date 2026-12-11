#!/bin/bash
# Read-only account that SQL alert rules run under. Rules are arbitrary SELECTs
# typed into the GUI, so they never touch the read/write app account, and this
# one cannot see webhook token hashes.
set -eu

mysql --protocol=socket -uroot -p"${MYSQL_ROOT_PASSWORD}" <<SQL
CREATE USER IF NOT EXISTS 'siem_ro'@'%' IDENTIFIED BY '${MYSQL_RO_PASSWORD}';
GRANT SELECT ON siem.logs   TO 'siem_ro'@'%';
GRANT SELECT ON siem.alerts TO 'siem_ro'@'%';
GRANT SELECT (id, name, slug, description, enabled, created_at, event_count, last_event_at)
    ON siem.webhooks TO 'siem_ro'@'%';
FLUSH PRIVILEGES;
SQL
