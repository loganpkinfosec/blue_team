/* config_test.c — config parser tests. OWNER: crew-1. */
#include "config.h"
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>

static int g_fail, g_run;
#define CHECK(c) do { g_run++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static siem_config C;
static int P(const char *s, int *line) { return config_parse(s, strlen(s), &C, line); }

static int write_tmp(char *path, const char *content, mode_t mode) {
    int fd = mkstemp(path);
    if (fd < 0) return -1;
    size_t n = strlen(content);
    if (write(fd, content, n) != (ssize_t)n) { close(fd); return -1; }
    if (fchmod(fd, mode) != 0) { close(fd); return -1; }
    close(fd);
    return 0;
}

int main(void) {
    int line = 0;
    CHECK(P("", &line) == 0 && C.listen_port == 9443 && strcmp(C.base_url, "https://gaia:8080") == 0 && C.max_body == 1048576 && C.workers == 0);
    CHECK(P("# c\n\n  listen_port = 9000 \nworkers=4\r\nbase_url=https://gaia:9000\nmax_body=2048\nmongo_pass=p=w d#x\nadmin_key=abc\n", &line) == 0);
    CHECK(C.listen_port == 9000 && C.workers == 4 && C.max_body == 2048 && strcmp(C.base_url, "https://gaia:9000") == 0);
    CHECK(strcmp(C.mongo_pass, "p=w d#x") == 0 && strcmp(C.admin_key, "abc") == 0);
    CHECK(P("scan_threads=3\nsweep_interval=5\ndb_sock=x.sock\n", NULL) == 0 && C.scan_threads == 3 && C.sweep_interval == 5 && strcmp(C.db_sock, "x.sock") == 0);
    CHECK(P("", NULL) == 0 && C.sweep_interval == 30 && C.scan_threads == 0 && P("scan_threads=65\n", NULL) == -ERANGE);
    CHECK(P("last=1", &line) == -ENOENT && line == 1);                       /* unknown key */
    CHECK(P("listen_port=1\nlisten_port=2\n", &line) == -EEXIST && line == 2); /* duplicate */
    CHECK(P("listen_port=0\n", NULL) == -ERANGE);
    CHECK(P("listen_port=65536\n", NULL) == -ERANGE);
    CHECK(P("listen_port=80x\n", NULL) == -EINVAL);
    CHECK(P("listen_port=-1\n", NULL) == -EINVAL);
    /* M6 keys */
    CHECK(P("", NULL) == 0 && strcmp(C.listen_addr, "127.0.0.1") == 0 && C.collector_port == 9444 && C.trust_proxy == 0);
    CHECK(P("listen_addr=::1\ncollector_port=9555\ntrust_proxy=1\n", NULL) == 0 && strcmp(C.listen_addr, "::1") == 0 && C.collector_port == 9555 && C.trust_proxy == 1);
    CHECK(P("listen_addr=gaia\n", NULL) == -EINVAL);
    CHECK(P("trust_proxy=2\n", NULL) == -ERANGE);
    CHECK(P("", NULL) == 0 && C.ws_idle_secs == 120);
    CHECK(P("ws_idle_secs=30\n", NULL) == 0 && C.ws_idle_secs == 30);
    CHECK(P("ws_idle_secs=1\n", NULL) == -ERANGE);
    /* D57 archive_retention_days: default 30, 1..3650 */
    CHECK(P("", NULL) == 0 && C.archive_retention_days == 30);
    CHECK(P("archive_retention_days=1\n", NULL) == 0 && C.archive_retention_days == 1);
    CHECK(P("archive_retention_days=3650\n", NULL) == 0 && C.archive_retention_days == 3650);
    CHECK(P("archive_retention_days = 90 \n", NULL) == 0 && C.archive_retention_days == 90);
    CHECK(P("archive_retention_days=0\n", NULL) == -ERANGE);
    CHECK(P("archive_retention_days=3651\n", NULL) == -ERANGE);
    CHECK(P("archive_retention_days=-1\n", NULL) == -EINVAL);
    CHECK(P("archive_retention_days=30d\n", NULL) == -EINVAL);
    CHECK(P("archive_retention_days=\n", NULL) == -EINVAL);
    CHECK(P("archive_retention_days=99999999999999999999\n", NULL) == -EINVAL);
    CHECK(P("archive_retention_days=30\narchive_retention_days=30\n", NULL) == -EEXIST);
    CHECK(P("listen_port=\n", NULL) == -EINVAL);
    CHECK(P("max_body=0\n", NULL) == -ERANGE);
    CHECK(P("max_body=999999999999\n", NULL) == -ERANGE);
    CHECK(P("max_body=16777216\n", NULL) == 0 && C.max_body == 16777216);       /* cap = 16 MiB */
    CHECK(P("max_body=16777217\n", NULL) == -ERANGE);
    CHECK(P("max_conns_per_ip=5\n", NULL) == 0 && C.max_conns_per_ip == 5);
    CHECK(P("", NULL) == 0 && C.max_conns_per_ip == 64);
    CHECK(P("max_conns_per_ip=0\n", NULL) == -ERANGE);
    /* base_url (D12): https:// prefix, no trailing slash, printable ASCII */
    CHECK(P("base_url=https://gaia:8080\n", NULL) == 0 && strcmp(C.base_url, "https://gaia:8080") == 0);   /* D67: a port is fine */
    CHECK(P("base_url=http://gaia:8080\n", NULL) == -EINVAL);
    CHECK(P("base_url=https://gaia:8080/\n", NULL) == -EINVAL);
    CHECK(P("base_url=https://\n", NULL) == -EINVAL);
    CHECK(P("base_url=https://ga ia\n", NULL) == -EINVAL);
    CHECK(P("base_url=ftp://gaia\n", NULL) == -EINVAL);
    CHECK(P("base_url=https://g\xc3\xa4ia\n", NULL) == -EINVAL);
    CHECK(P("workers=100000\n", NULL) == -ERANGE);
    CHECK(P("novalue\n", &line) == -EINVAL && line == 1);
    CHECK(P("web_root=\n", NULL) == -EINVAL);
    CHECK(config_parse("web_root=a\0b\n", 13, &C, NULL) == -EINVAL);        /* NUL byte */
    {
        char *big = malloc(CFG_LINE_MAX + 64);
        memset(big, 'a', CFG_LINE_MAX + 63); big[CFG_LINE_MAX + 63] = 0;
        memcpy(big, "web_root=", 9);
        CHECK(P(big, NULL) == -E2BIG);                                       /* overlong line */
        memset(big, 'a', 600); memcpy(big, "web_root=", 9); big[600] = '\n'; big[601] = 0;
        CHECK(P(big, NULL) == -E2BIG);                                       /* value >= CFG_STR_MAX */
        free(big);
    }
    /* parse failure wipes the struct (no partial secrets) */
    CHECK(P("admin_key=secret\nbogus=1\n", NULL) == -ENOENT && C.admin_key[0] == 0);

    /* M13 D62/D65 notify keys */
    CHECK(P("", NULL) == 0 && C.notify_enabled == 1 && C.smtp_port == 465 && strcmp(C.smtp_host, "smtp.gmail.com") == 0 &&
          strcmp(C.smtp_secret_file, "deploy/smtp.secret") == 0 && C.notify_from[0] == 0 && C.notify_throttle_ms == 2000 &&
          C.notify_poll_ms == 500 && C.notify_max_per_day == 450 && C.alert_on_hit_max_per_sec == 100 && C.notify_default_to[0]);
    CHECK(P("notify_enabled=0\nsmtp_host=mail.example.org\nsmtp_port=2465\nsmtp_secret_file=/x/s\nnotify_from=a@b.org\n"
            "notify_default_to=c.d@e.org\nnotify_throttle_ms=500\nnotify_poll_ms=100\nnotify_max_per_day=1\nalert_on_hit_max_per_sec=0\n", NULL) == 0);
    CHECK(C.notify_enabled == 0 && C.smtp_port == 2465 && strcmp(C.smtp_host, "mail.example.org") == 0 && strcmp(C.notify_from, "a@b.org") == 0 &&
          strcmp(C.notify_default_to, "c.d@e.org") == 0 && C.notify_throttle_ms == 500 && C.notify_poll_ms == 100 && C.notify_max_per_day == 1 &&
          C.alert_on_hit_max_per_sec == 0);
    CHECK(P("notify_throttle_ms=3600000\nnotify_poll_ms=10000\nnotify_max_per_day=100000\nalert_on_hit_max_per_sec=1000000\n", NULL) == 0);
    CHECK(P("notify_throttle_ms=499\n", NULL) == -ERANGE && P("notify_throttle_ms=3600001\n", NULL) == -ERANGE);
    CHECK(P("notify_poll_ms=99\n", NULL) == -ERANGE && P("notify_poll_ms=10001\n", NULL) == -ERANGE);
    CHECK(P("notify_max_per_day=0\n", NULL) == -ERANGE && P("notify_max_per_day=100001\n", NULL) == -ERANGE);
    CHECK(P("alert_on_hit_max_per_sec=1000001\n", NULL) == -ERANGE && P("notify_enabled=2\n", NULL) < 0 && P("smtp_port=0\n", NULL) == -ERANGE);
    CHECK(P("notify_default_to=a@b.org,c@d.org\n", NULL) < 0 && P("notify_from=x\n", NULL) < 0 && P("notify_default_to=a b@c.org\n", NULL) < 0);
    CHECK(P("smtp_host=evil host\n", NULL) < 0 && P("smtp_host=a/b\n", NULL) < 0);
    CHECK(P("notify_interval_secs=60\n", NULL) == -ENOENT && P("notify_max_per_hour=5\n", NULL) == -ENOENT);   /* D65 dropped */
    /* M15 D68/D69: schema_dir + proctree caps */
    CHECK(P("", NULL) == 0 && strcmp(C.schema_dir, "web/schemas") == 0 && C.proctree_events_max == 2000 && C.proctree_sib_max == 50
          && C.proctree_act_max == 200 && C.proctree_window_s == 600);
    CHECK(P("schema_dir=/opt/s\nproctree_events_max=10\nproctree_sib_max=0\nproctree_act_max=10000\nproctree_window_s=86400\n", NULL) == 0
          && strcmp(C.schema_dir, "/opt/s") == 0 && C.proctree_events_max == 10 && C.proctree_sib_max == 0 && C.proctree_act_max == 10000
          && C.proctree_window_s == 86400);
    CHECK(P("proctree_events_max=0\n", NULL) == -ERANGE && P("proctree_events_max=20001\n", NULL) == -ERANGE);
    CHECK(P("proctree_sib_max=1001\n", NULL) == -ERANGE && P("proctree_act_max=-1\n", NULL) < 0 && P("proctree_window_s=0\n", NULL) == -ERANGE);
    CHECK(P("schema_dir=\n", NULL) < 0 && P("proctree_window_s=1x\n", NULL) < 0);

    /* M16 D72 nginx_log_*: a made-up token */
    {
#define TK "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopA"
        CHECK(P("", NULL) == 0 && !C.nginx_log_uri[0] && !C.nginx_log_token[0] && C.nginx_log_uids_n == 1 && C.nginx_log_uids[0] == 101 &&
              C.nginx_log_max_per_sec == 2000 && !strcmp(C.nginx_log_socket, "deploy/run/nginxlog/nginx.sock"));
        CHECK(P("nginx_log_uri=\n", NULL) == 0 && !C.nginx_log_token[0]);
        CHECK(P("nginx_log_uri=" TK "\n", NULL) == 0 && !strcmp(C.nginx_log_token, TK) && !strcmp(C.nginx_log_uri, TK));
        CHECK(P("nginx_log_uri=https://gaia:8080/hook/" TK "\n", NULL) == 0 && !strcmp(C.nginx_log_token, TK));
        CHECK(P("nginx_log_uri = wss://gaia:8080/hook/" TK " \n", NULL) == 0 && !strcmp(C.nginx_log_token, TK));
        static const char *const BAD[] = {
            "http://gaia/hook/" TK, "https://gaia/hook/" TK "/", "https://gaia/hook/" TK "?a", "https://gaia/hook/",
            "https://gaia/" TK, "https:///hook/" TK, "abc", TK "A", "/hook/" TK,
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopB",     /* encoding */
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",     /* weak */
        };
        for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
            char b[256];
            (void)snprintf(b, sizeof b, "workers=2\nnginx_log_uri=%s\n", BAD[i]);
            line = 0;
            CHECK(P(b, &line) == -EINVAL && line == 2);        /* refused with its line number */
        }
        char big[CFG_STR_MAX + 64];
        int bn = snprintf(big, sizeof big, "nginx_log_uri=https://");
        memset(big + bn, 'h', CFG_STR_MAX); big[bn + CFG_STR_MAX] = '\0';
        CHECK(P(big, &line) == -E2BIG && line == 1);
        CHECK(P("nginx_log_uri=" TK "\nnginx_log_uri=" TK "\n", &line) == -EEXIST && line == 2);

        CHECK(P("nginx_log_uids=101,33,0\n", NULL) == 0 && C.nginx_log_uids_n == 3 && C.nginx_log_uids[1] == 33 && C.nginx_log_uids[2] == 0);
        CHECK(P("nginx_log_uids=7\n", NULL) == 0 && C.nginx_log_uids_n == 1 && C.nginx_log_uids[0] == 7);
        CHECK(P("nginx_log_uids=1,2,3,4,5,6,7,8\n", NULL) == 0 && C.nginx_log_uids_n == 8 && C.nginx_log_uids[7] == 8);
        CHECK(P("nginx_log_uids=1,2,3,4,5,6,7,8,9\n", NULL) == -E2BIG);
        CHECK(P("nginx_log_uids=4294967294\n", NULL) == 0 && C.nginx_log_uids[0] == 4294967294u);
        CHECK(P("nginx_log_uids=4294967295\n", NULL) == -ERANGE);
        CHECK(P("nginx_log_uids=\n", NULL) < 0 && P("nginx_log_uids=1,\n", NULL) < 0 && P("nginx_log_uids=,1\n", NULL) < 0);
        CHECK(P("nginx_log_uids=1, 2\n", NULL) < 0 && P("nginx_log_uids=-1\n", NULL) < 0 && P("nginx_log_uids=nginx\n", NULL) < 0);

        CHECK(P("nginx_log_max_per_sec=1\n", NULL) == 0 && C.nginx_log_max_per_sec == 1);
        CHECK(P("nginx_log_max_per_sec=100000\n", NULL) == 0 && C.nginx_log_max_per_sec == 100000);
        CHECK(P("nginx_log_max_per_sec=0\n", NULL) == -ERANGE && P("nginx_log_max_per_sec=100001\n", NULL) == -ERANGE);

        char sk[200];
        int sn = snprintf(sk, sizeof sk, "nginx_log_socket=");
        memset(sk + sn, 's', 107); sk[sn + 107] = '\0';
        CHECK(P(sk, NULL) == 0 && strlen(C.nginx_log_socket) == 107);   /* sun_path is 108 with the NUL */
        sk[sn + 107] = 's'; sk[sn + 108] = '\0';
        CHECK(P(sk, NULL) == -E2BIG);
        CHECK(P("nginx_log_socket=\n", NULL) == -EINVAL);

        CHECK(P("nginx_log_uri=" TK "\n", NULL) == 0 && C.nginx_log_token[0]);
        config_wipe(&C);
        int nz = 0;
        for (size_t i = 0; i < sizeof C.nginx_log_uri; i++) nz |= C.nginx_log_uri[i];
        for (size_t i = 0; i < sizeof C.nginx_log_token; i++) nz |= C.nginx_log_token[i];
        CHECK(nz == 0);
    }

    char p1[] = "/tmp/siem_cfg_XXXXXX", p2[] = "/tmp/siem_cfg_XXXXXX", p3[] = "/tmp/siem_cfg_XXXXXX", p4[] = "/tmp/siem_cfg_XXXXXX";
    /* file loading + permission refusal */
    CHECK(write_tmp(p1, "listen_port=1234\n", 0600) == 0);
    CHECK(config_load(p1, &C, &line) == 0 && C.listen_port == 1234);
    CHECK(write_tmp(p2, "listen_port=1234\n", 0640) == 0);
    CHECK(config_load(p2, &C, &line) == -EACCES);                            /* group-readable */
    CHECK(write_tmp(p3, "listen_port=1234\n", 0604) == 0);
    CHECK(config_load(p3, &C, &line) == -EACCES);                            /* world-readable */
    CHECK(write_tmp(p4, "bad line\n", 0600) == 0);
    CHECK(config_load(p4, &C, &line) == -EINVAL && line == 1);
    CHECK(config_load("/nonexistent/siem.conf", &C, &line) == -ENOENT);
    CHECK(config_load("/tmp", &C, &line) < 0);                               /* directory */
    char ln[] = "/tmp/siem_cfg_lnXXXXXX";
    {   /* symlink refused (O_NOFOLLOW) */
        int lfd = mkstemp(ln); CHECK(lfd >= 0); if (lfd >= 0) close(lfd);
        unlink(ln);
        CHECK(symlink(p1, ln) == 0);
        CHECK(config_load(ln, &C, &line) < 0);
        unlink(ln);
    }
    unlink(p1); unlink(p2); unlink(p3); unlink(p4);

    printf("config_test: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
