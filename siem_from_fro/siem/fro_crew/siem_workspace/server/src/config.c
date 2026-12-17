/* config.c — strict key=value parser for deploy/siemd.conf. OWNER: crew-1; archive_retention_days (D57): crew-2. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config.h"
#include "notify.h"
#include "token.h"
#include <stdio.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

void config_defaults(siem_config *c) {
    memset(c, 0, sizeof *c);
    c->listen_port = 9443;   /* siemd behind nginx (D30/D67) */
    c->collector_port = 9444;
    (void)snprintf(c->listen_addr, sizeof c->listen_addr, "127.0.0.1");
    c->workers = 0;
    c->mongo_port = 27017;
    c->max_body = 1048576;
    c->max_conns_per_ip = 64;
    c->ws_idle_secs = 120;     /* D44 */
    c->archive_retention_days = 30;   /* D57 */
    c->ingest_batch_max_docs = 256; c->ingest_batch_max_bytes = 4194304; c->ingest_batch_max_wait_us = 2000;   /* D59 */
    c->sweep_interval = 30;   /* scan_threads 0 = nproc */
    c->notify_enabled = 1; c->smtp_port = 465; c->notify_throttle_ms = 2000; c->notify_poll_ms = 500; c->notify_max_per_day = 450;   /* D62, D65 */
    c->alert_on_hit_max_per_sec = 100;   /* D65 */
    c->proctree_events_max = 2000; c->proctree_sib_max = 50; c->proctree_act_max = 200; c->proctree_window_s = 600;   /* D69 */
    (void)snprintf(c->schema_dir, sizeof c->schema_dir, "web/schemas");   /* D68 */
    (void)snprintf(c->nginx_log_socket, sizeof c->nginx_log_socket, "deploy/run/nginxlog/nginx.sock");   /* M16 D72; uri empty = off */
    c->nginx_log_uids[0] = 101; c->nginx_log_uids_n = 1; c->nginx_log_max_per_sec = 2000;
    (void)snprintf(c->smtp_host, sizeof c->smtp_host, "smtp.gmail.com");
    (void)snprintf(c->smtp_secret_file, sizeof c->smtp_secret_file, "deploy/smtp.secret");
    (void)snprintf(c->notify_default_to, sizeof c->notify_default_to, "loganpkinfosec@gmail.com");   /* notify_from empty = the smtp user */
    (void)snprintf(c->db_sock, sizeof c->db_sock, "deploy/run/siem-db.sock");
    (void)snprintf(c->base_url, sizeof c->base_url, "https://gaia:8080");   /* D67 front door */
    (void)snprintf(c->cert, sizeof c->cert, "deploy/certs/gaia.crt");
    (void)snprintf(c->key, sizeof c->key, "deploy/certs/gaia.key");
    (void)snprintf(c->web_root, sizeof c->web_root, "web");
    (void)snprintf(c->mongo_host, sizeof c->mongo_host, "127.0.0.1");
    (void)snprintf(c->mongo_authdb, sizeof c->mongo_authdb, "siem");
    (void)snprintf(c->mongo_db, sizeof c->mongo_db, "siem");
}

void config_wipe(siem_config *c) { secure_zero(c, sizeof *c); }

static int parse_int(const char *s, size_t n, long lo, long hi, long *out) {
    if (n == 0 || n > 18) return -EINVAL;
    long v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -EINVAL;
        v = v * 10 + (s[i] - '0');
    }
    if (v < lo || v > hi) return -ERANGE;
    *out = v;
    return 0;
}

/* D12/L6: "https://" + host[:port], printable ASCII, no spaces, no trailing slash. */
static int base_url_ok(const char *v, size_t n) {
    if (n <= 8 || memcmp(v, "https://", 8) != 0 || v[n - 1] == '/') return -EINVAL;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)v[i] <= 0x20 || (unsigned char)v[i] >= 0x7f) return -EINVAL;
    return 0;
}

static int set_str(char *dst, const char *v, size_t n) {
    if (n == 0 || n >= CFG_STR_MAX) return n ? -E2BIG : -EINVAL;
    memcpy(dst, v, n);
    dst[n] = '\0';
    return 0;
}

enum { K_PORT, K_BASE, K_CERT, K_KEY, K_WEB, K_WORKERS, K_BODY, K_MHOST, K_MPORT, K_MUSER, K_MPASS,
       K_MAUTH, K_MDB, K_ADMIN, K_CPI, K_SCAN, K_SWEEP, K_DBSOCK, K_LADDR, K_CPORT, K_TPROXY, K_WSIDLE, K_ARETAIN, K_IBDOCS, K_IBBYTES, K_IBWAIT,
       K_NOTIFY, K_SMTPHOST, K_SMTPPORT, K_SMTPSECRET, K_NFROM, K_NTO, K_NTHROT, K_NPOLL, K_NDAY, K_HITMAX,
       K_SCHEMADIR, K_PTEV, K_PTSIB, K_PTACT, K_PTWIN, K_NGURI, K_NGSOCK, K_NGUIDS, K_NGMAX, K_COUNT };
static const char *const KEYS[K_COUNT] = { "listen_port", "base_url", "cert", "key", "web_root", "workers",
    "max_body", "mongo_host", "mongo_port", "mongo_user", "mongo_pass", "mongo_authdb", "mongo_db", "admin_key", "max_conns_per_ip",
    "scan_threads", "sweep_interval", "db_sock", "listen_addr", "collector_port", "trust_proxy", "ws_idle_secs",
    "archive_retention_days", "ingest_batch_max_docs", "ingest_batch_max_bytes", "ingest_batch_max_wait_us",
    "notify_enabled", "smtp_host", "smtp_port", "smtp_secret_file", "notify_from", "notify_default_to", "notify_throttle_ms",
    "notify_poll_ms", "notify_max_per_day", "alert_on_hit_max_per_sec",
    "schema_dir", "proctree_events_max", "proctree_sib_max", "proctree_act_max", "proctree_window_s",
    "nginx_log_uri", "nginx_log_socket", "nginx_log_uids", "nginx_log_max_per_sec" };
_Static_assert(K_COUNT <= 64, "config_parse tracks seen keys in a uint64_t");

/* M16 D72: empty = off; else a webhook URI or bare token whose token passes the D71 checks. */
static int set_nginx_uri(siem_config *c, const char *v, size_t n) {
    str_t tok;
    if (n == 0) return 0;
    if (n >= CFG_STR_MAX) return -E2BIG;
    if (!token_from_uri((str_t){ v, n }, &tok) || !token_validate_custom(tok, NULL)) return -EINVAL;
    memcpy(c->nginx_log_token, tok.p, TOKEN_STR_LEN);   /* validated: exactly TOKEN_STR_LEN chars */
    c->nginx_log_token[TOKEN_STR_LEN] = '\0';
    return set_str(c->nginx_log_uri, v, n);
}

/* "101" or "101,33": 1..CFG_NGINX_UIDS_MAX decimal uids, no blanks; (uid_t)-1 is not a uid. */
static int set_nginx_uids(siem_config *c, const char *v, size_t n) {
    int cnt = 0, rc;
    for (size_t i = 0;;) {
        const char *cm = i < n ? memchr(v + i, ',', n - i) : NULL;
        size_t l = cm ? (size_t)(cm - (v + i)) : n - i;
        long x;
        if (cnt == CFG_NGINX_UIDS_MAX) return -E2BIG;
        if ((rc = parse_int(v + i, l, 0, 4294967294L, &x))) return rc;
        c->nginx_log_uids[cnt++] = (unsigned)x;
        if (!cm) break;
        i += l + 1;
    }
    c->nginx_log_uids_n = cnt;
    return 0;
}

static int apply(siem_config *c, int k, const char *v, size_t n) {
    long x;
    int rc;
    switch (k) {
    case K_PORT:    if ((rc = parse_int(v, n, 1, 65535, &x))) return rc; c->listen_port = (int)x; return 0;
    case K_WORKERS: if ((rc = parse_int(v, n, 0, 64, &x))) return rc; c->workers = (int)x; return 0;
    case K_MPORT:   if ((rc = parse_int(v, n, 1, 65535, &x))) return rc; c->mongo_port = (int)x; return 0;
    case K_BODY:    if ((rc = parse_int(v, n, 1, 16L << 20, &x))) return rc; c->max_body = (size_t)x; return 0;
    case K_CPI:     if ((rc = parse_int(v, n, 1, 65535, &x))) return rc; c->max_conns_per_ip = (int)x; return 0;
    case K_SCAN:    if ((rc = parse_int(v, n, 0, 64, &x))) return rc; c->scan_threads = (int)x; return 0;
    case K_SWEEP:   if ((rc = parse_int(v, n, 1, 86400, &x))) return rc; c->sweep_interval = (int)x; return 0;
    case K_DBSOCK:  return set_str(c->db_sock, v, n);
    case K_CPORT:   if ((rc = parse_int(v, n, 1, 65535, &x))) return rc; c->collector_port = (int)x; return 0;
    case K_TPROXY:  if ((rc = parse_int(v, n, 0, 1, &x))) return rc; c->trust_proxy = (int)x; return 0;
    case K_WSIDLE:  if ((rc = parse_int(v, n, 2, 86400, &x))) return rc; c->ws_idle_secs = (int)x; return 0;
    case K_ARETAIN: if ((rc = parse_int(v, n, 1, 3650, &x))) return rc; c->archive_retention_days = (int)x; return 0;   /* D57 */
    case K_IBDOCS:  if ((rc = parse_int(v, n, 1, 1000, &x))) return rc; c->ingest_batch_max_docs = (int)x; return 0;   /* D59 */
    case K_IBBYTES: if ((rc = parse_int(v, n, 65536, 16L << 20, &x))) return rc; c->ingest_batch_max_bytes = (size_t)x; return 0;
    case K_IBWAIT:  if ((rc = parse_int(v, n, 0, 100000, &x))) return rc; c->ingest_batch_max_wait_us = (int)x; return 0;
    case K_NOTIFY:  if ((rc = parse_int(v, n, 0, 1, &x))) return rc; c->notify_enabled = (int)x; return 0;   /* M13 D62 */
    case K_SMTPPORT: if ((rc = parse_int(v, n, 1, 65535, &x))) return rc; c->smtp_port = (int)x; return 0;
    case K_NTHROT:  if ((rc = parse_int(v, n, 500, 3600000, &x))) return rc; c->notify_throttle_ms = (int)x; return 0;   /* D65 */
    case K_NPOLL:   if ((rc = parse_int(v, n, 100, 10000, &x))) return rc; c->notify_poll_ms = (int)x; return 0;
    case K_NDAY:    if ((rc = parse_int(v, n, 1, 100000, &x))) return rc; c->notify_max_per_day = (int)x; return 0;
    case K_HITMAX:  if ((rc = parse_int(v, n, 0, 1000000, &x))) return rc; c->alert_on_hit_max_per_sec = (int)x; return 0;
    case K_PTEV:    if ((rc = parse_int(v, n, 1, 20000, &x))) return rc; c->proctree_events_max = (int)x; return 0;   /* D69 */
    case K_PTSIB:   if ((rc = parse_int(v, n, 0, 1000, &x))) return rc; c->proctree_sib_max = (int)x; return 0;
    case K_PTACT:   if ((rc = parse_int(v, n, 0, 10000, &x))) return rc; c->proctree_act_max = (int)x; return 0;
    case K_PTWIN:   if ((rc = parse_int(v, n, 1, 86400, &x))) return rc; c->proctree_window_s = (int)x; return 0;
    case K_NGURI:   return set_nginx_uri(c, v, n);   /* M16 D72 */
    case K_NGSOCK:  return n >= sizeof ((struct sockaddr_un *)0)->sun_path ? -E2BIG : set_str(c->nginx_log_socket, v, n);
    case K_NGUIDS:  return set_nginx_uids(c, v, n);
    case K_NGMAX:   if ((rc = parse_int(v, n, 1, 100000, &x))) return rc; c->nginx_log_max_per_sec = (int)x; return 0;
    case K_SCHEMADIR: return n ? set_str(c->schema_dir, v, n) : -EINVAL;   /* D68 */
    case K_SMTPHOST:
        for (size_t i = 0; i < n; i++)
            if (!((v[i] >= 'a' && v[i] <= 'z') || (v[i] >= 'A' && v[i] <= 'Z') || (v[i] >= '0' && v[i] <= '9') || v[i] == '.' || v[i] == '-'))
                return -EINVAL;
        return n > 253 ? -E2BIG : set_str(c->smtp_host, v, n);
    case K_SMTPSECRET: return set_str(c->smtp_secret_file, v, n);
    case K_NFROM:   return notify_addr_ok(v, n) ? set_str(c->notify_from, v, n) : -EINVAL;
    case K_NTO:     return notify_addr_ok(v, n) ? set_str(c->notify_default_to, v, n) : -EINVAL;
    case K_LADDR: {
        unsigned char a[16];
        if ((rc = set_str(c->listen_addr, v, n))) return rc;
        return inet_pton(AF_INET, c->listen_addr, a) == 1 || inet_pton(AF_INET6, c->listen_addr, a) == 1 ? 0 : -EINVAL;
    }
    case K_BASE:    if ((rc = base_url_ok(v, n))) return rc; return set_str(c->base_url, v, n);
    case K_CERT:    return set_str(c->cert, v, n);
    case K_KEY:     return set_str(c->key, v, n);
    case K_WEB:     return set_str(c->web_root, v, n);
    case K_MHOST:   return set_str(c->mongo_host, v, n);
    case K_MUSER:   return set_str(c->mongo_user, v, n);
    case K_MPASS:   return set_str(c->mongo_pass, v, n);
    case K_MAUTH:   return set_str(c->mongo_authdb, v, n);
    case K_MDB:     return set_str(c->mongo_db, v, n);
    case K_ADMIN:   return set_str(c->admin_key, v, n);
    default:        return -EINVAL;
    }
}

int config_parse(const char *text, size_t n, siem_config *c, int *line_out) {
    uint64_t seen = 0;
    int lineno = 0, rc = 0;
    size_t pos = 0;
    config_defaults(c);
    while (pos < n) {
        const char *ls = text + pos;
        const char *nl = memchr(ls, '\n', n - pos);
        size_t ll = nl ? (size_t)(nl - ls) : n - pos;
        pos += ll + (nl ? 1 : 0);
        lineno++;
        if (ll > CFG_LINE_MAX) { rc = -E2BIG; goto bad; }
        if (ll && ls[ll - 1] == '\r') ll--;
        if (memchr(ls, 0, ll)) { rc = -EINVAL; goto bad; }
        while (ll && (*ls == ' ' || *ls == '\t')) { ls++; ll--; }
        while (ll && (ls[ll - 1] == ' ' || ls[ll - 1] == '\t')) ll--;
        if (ll == 0 || *ls == '#') continue;
        const char *eq = memchr(ls, '=', ll);
        if (!eq) { rc = -EINVAL; goto bad; }
        size_t kl = (size_t)(eq - ls);
        const char *ke = ls + kl;
        while (kl && (ke[-1] == ' ' || ke[-1] == '\t')) { kl--; ke--; }
        const char *v = eq + 1;
        size_t vl = ll - (size_t)(v - ls);
        while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
        int k = -1;
        for (int i = 0; i < K_COUNT; i++)
            if (strlen(KEYS[i]) == kl && memcmp(KEYS[i], ls, kl) == 0) { k = i; break; }
        if (k < 0) { rc = -ENOENT; goto bad; }          /* unknown key */
        if (seen & (1ull << k)) { rc = -EEXIST; goto bad; } /* duplicate */
        seen |= 1ull << k;
        if ((rc = apply(c, k, v, vl))) goto bad;
    }
    if (line_out) *line_out = 0;
    return 0;
bad:
    if (line_out) *line_out = lineno;
    config_wipe(c);
    return rc;
}

int config_read_private(const char *path, char **out, size_t *outn) {
    *out = NULL; *outn = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) < 0) { int e = errno; close(fd); return -e; }
    if (!S_ISREG(st.st_mode)) { close(fd); return -EINVAL; }
    if (st.st_mode & 077) { close(fd); return -EACCES; }
    if (st.st_uid != geteuid()) { close(fd); return -EACCES; }
    if (st.st_size < 0 || st.st_size > (1 << 20)) { close(fd); return -E2BIG; }
    size_t sz = (size_t)st.st_size, got = 0;
    char *buf = malloc(sz + 1);
    if (!buf) { close(fd); return -ENOMEM; }
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) { if (errno == EINTR) continue; int e = errno; close(fd); secure_zero(buf, sz); free(buf); return -e; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    *out = buf; *outn = got;
    return 0;
}

int config_load(const char *path, siem_config *c, int *line_out) {
    if (line_out) *line_out = 0;
    char *buf; size_t got;
    int rc = config_read_private(path, &buf, &got);
    if (rc) return rc;
    rc = config_parse(buf, got, c, line_out);
    secure_zero(buf, got);
    free(buf);
    return rc;
}
