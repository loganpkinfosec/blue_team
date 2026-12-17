/* config.c — strict key=value parser for deploy/siemd.conf. OWNER: crew-1. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config.h"
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

void config_defaults(siem_config *c) {
    memset(c, 0, sizeof *c);
    c->listen_port = 8443;
    c->workers = 0;
    c->mongo_port = 27017;
    c->max_body = 1048576;
    c->max_conns_per_ip = 64;
    c->sweep_interval = 30;   /* scan_threads 0 = nproc */
    (void)snprintf(c->db_sock, sizeof c->db_sock, "deploy/run/siem-db.sock");
    (void)snprintf(c->base_url, sizeof c->base_url, "https://gaia:8443");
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
       K_MAUTH, K_MDB, K_ADMIN, K_CPI, K_SCAN, K_SWEEP, K_DBSOCK, K_COUNT };
static const char *const KEYS[K_COUNT] = { "listen_port", "base_url", "cert", "key", "web_root", "workers",
    "max_body", "mongo_host", "mongo_port", "mongo_user", "mongo_pass", "mongo_authdb", "mongo_db", "admin_key", "max_conns_per_ip",
    "scan_threads", "sweep_interval", "db_sock" };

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
    unsigned seen = 0;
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
        if (seen & (1u << k)) { rc = -EEXIST; goto bad; } /* duplicate */
        seen |= 1u << k;
        if ((rc = apply(c, k, v, vl))) goto bad;
    }
    if (line_out) *line_out = 0;
    return 0;
bad:
    if (line_out) *line_out = lineno;
    config_wipe(c);
    return rc;
}

int config_load(const char *path, siem_config *c, int *line_out) {
    if (line_out) *line_out = 0;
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
    int rc = config_parse(buf, got, c, line_out);
    secure_zero(buf, sz);
    free(buf);
    return rc;
}
