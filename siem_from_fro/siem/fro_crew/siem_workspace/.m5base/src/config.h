/* config.h — deploy/siemd.conf parser. OWNER: crew-1. */
#ifndef SIEM_CONFIG_H
#define SIEM_CONFIG_H
#include "common.h"

#define CFG_LINE_MAX 4096
#define CFG_STR_MAX  512

typedef struct siem_config {
    int  listen_port, workers, mongo_port, max_conns_per_ip, scan_threads, sweep_interval;
    size_t max_body;
    char base_url[CFG_STR_MAX], cert[CFG_STR_MAX], key[CFG_STR_MAX], web_root[CFG_STR_MAX];
    char mongo_host[CFG_STR_MAX], mongo_user[CFG_STR_MAX], mongo_pass[CFG_STR_MAX];
    char mongo_authdb[CFG_STR_MAX], mongo_db[CFG_STR_MAX], admin_key[CFG_STR_MAX], db_sock[CFG_STR_MAX];
} siem_config;

void config_defaults(siem_config *c);
/* Parse text (strict whitelist; dup keys, overlong lines/values, bad numbers rejected).
 * Returns 0 or negative errno; *line_out = offending line (1-based) on error if non-NULL. */
int config_parse(const char *text, size_t n, siem_config *c, int *line_out);
/* Open+fstat file, refuse if mode & 077 (-EACCES) or not a regular file, then config_parse. */
int config_load(const char *path, siem_config *c, int *line_out);
void config_wipe(siem_config *c);
#endif
