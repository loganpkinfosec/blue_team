/* config.h — deploy/siemd.conf parser. OWNER: crew-1; archive_retention_days (D57): crew-2. M13 notify keys, M15 schema_dir + proctree_*, M16 nginx_log_*: crew-1. */
#ifndef SIEM_CONFIG_H
#define SIEM_CONFIG_H
#include "common.h"
#include "token.h"

#define CFG_LINE_MAX 4096
#define CFG_STR_MAX  512
#define CFG_NGINX_UIDS_MAX 8

typedef struct siem_config {
    int  listen_port, workers, mongo_port, max_conns_per_ip, scan_threads, sweep_interval, collector_port, trust_proxy, ws_idle_secs;
    int  archive_retention_days;   /* D57: closed alerts are deleted this many days after closure.closed_at (1..3650) */
    int  ingest_batch_max_docs, ingest_batch_max_wait_us;   /* D59 group commit: 1..1000 (1 = kill switch), 0..100000 */
    size_t ingest_batch_max_bytes;                          /* D59: 65536..16777216 */
    size_t max_body;
    char base_url[CFG_STR_MAX], cert[CFG_STR_MAX], key[CFG_STR_MAX], web_root[CFG_STR_MAX];
    char mongo_host[CFG_STR_MAX], mongo_user[CFG_STR_MAX], mongo_pass[CFG_STR_MAX];
    char mongo_authdb[CFG_STR_MAX], mongo_db[CFG_STR_MAX], admin_key[CFG_STR_MAX], db_sock[CFG_STR_MAX];
    char listen_addr[CFG_STR_MAX];   /* IPv4/IPv6 literal (inet_pton-checked); both binaries bind it */
    /* M13 D62 mailer (siemd) + D60 hit-alert flood guard (collector) */
    int  notify_enabled, smtp_port, notify_throttle_ms, notify_poll_ms, notify_max_per_day, alert_on_hit_max_per_sec;   /* D65 */
    char smtp_host[CFG_STR_MAX], smtp_secret_file[CFG_STR_MAX], notify_from[CFG_STR_MAX], notify_default_to[CFG_STR_MAX];
    /* M15 D68 schema registry dir + D69 proctree caps (read by proctree.c) */
    int  proctree_events_max, proctree_sib_max, proctree_act_max, proctree_window_s;
    char schema_dir[CFG_STR_MAX];
    /* M16 D72 nginx access logs: uri empty = off; the token is derived from it at parse. Both are SECRETS (never log). */
    char nginx_log_uri[CFG_STR_MAX], nginx_log_token[TOKEN_STR_LEN + 1], nginx_log_socket[CFG_STR_MAX];
    unsigned nginx_log_uids[CFG_NGINX_UIDS_MAX];
    int  nginx_log_uids_n, nginx_log_max_per_sec;
} siem_config;

void config_defaults(siem_config *c);
/* Parse text (strict whitelist; dup keys, overlong lines/values, bad numbers rejected).
 * Returns 0 or negative errno; *line_out = offending line (1-based) on error if non-NULL. */
int config_parse(const char *text, size_t n, siem_config *c, int *line_out);
/* Open+fstat file, refuse if mode & 077 (-EACCES) or not a regular file, then config_parse. */
int config_load(const char *path, siem_config *c, int *line_out);
void config_wipe(siem_config *c);
/* Read a private file (regular, owner = euid, mode & 077 == 0, <= 1 MiB) into a NUL-terminated malloc buffer.
 * The caller secure_zero()s and frees *out. 0 or negative errno (-EACCES for mode/owner). */
int config_read_private(const char *path, char **out, size_t *outn);
#endif
