/* dbsock.c — read-only event query service on a Unix socket (D15c). OWNER: crew-3.
 * Dir 0700 + socket 0600, peer uid must equal euid. Frame = 4-byte LE length + JSON, both ways.
 * The filter goes through nosql_filter_build only; collection is always `events`. */
#include "dbpool.h"
#include "json.h"
#include "net.h"
#include "nosql.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_REQ   (64 * 1024)
#define MAX_RESP  (16u << 20)
#define MAX_CONNS 16
#define IO_SEC    5

static int g_fd = -1;
static atomic_int g_stop;
static pthread_t g_acc;
static atomic_int g_conns;
static char g_path[sizeof(((struct sockaddr_un *)0)->sun_path)];

static int read_full(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}

/* resp->p[0..4) is reserved for the length prefix. */
static int send_frame(int fd, buf_t *resp) {
    uint32_t n = (uint32_t)(resp->len - 4);
    for (int i = 0; i < 4; i++) resp->p[i] = (uint8_t)(n >> (8 * i));
    for (size_t off = 0; off < resp->len;) {
        ssize_t w = send(fd, resp->p + off, resp->len - off, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int reply_error(int fd, buf_t *resp, const char *msg) {
    buf_reset(resp);
    int rc = buf_append(resp, "\0\0\0\0{\"error\":", sizeof "\0\0\0\0{\"error\":" - 1);
    if (rc == 0) rc = json_write_str(resp, msg, strlen(msg));
    if (rc == 0) rc = buf_append_byte(resp, '}');
    return rc == 0 ? send_frame(fd, resp) : -1;
}

/* The json tree has no source spans, so re-serialise the filter for nosql_filter_build. */
static int dump(buf_t *b, const json_val *v) {
    char num[40];
    int rc = 0;
    switch (json_typeof(v)) {
    case JSON_NULL: return buf_append_str(b, "null");
    case JSON_BOOL: return buf_append_str(b, v->b ? "true" : "false");
    case JSON_NUM: snprintf(num, sizeof num, "%.17g", v->u.num); return buf_append_str(b, num);
    case JSON_STR: return json_write_str(b, v->u.str, v->len);
    case JSON_ARR:
        rc = buf_append_byte(b, '[');
        for (size_t i = 0; rc == 0 && i < v->len; i++) {
            if (i) rc = buf_append_byte(b, ',');
            if (rc == 0) rc = dump(b, &v->u.items[i]);
        }
        return rc ? rc : buf_append_byte(b, ']');
    default:
        rc = buf_append_byte(b, '{');
        for (size_t i = 0; rc == 0 && i < v->len; i++) {
            const json_val *m = &v->u.items[i];
            if (i) rc = buf_append_byte(b, ',');
            if (rc == 0) rc = json_write_str(b, m->key, m->klen);
            if (rc == 0) rc = buf_append_byte(b, ':');
            if (rc == 0) rc = dump(b, m);
        }
        return rc ? rc : buf_append_byte(b, '}');
    }
}

typedef struct { buf_t *out; int n, err; } evctx;

static int ev_cb(const uint8_t *d, size_t l, void *ud) {
    evctx *x = ud;
    if (x->out->len > MAX_RESP) return 1;   /* response cap: remaining events are dropped */
    int rc = x->n ? buf_append_byte(x->out, ',') : 0;
    if (rc == 0) rc = bson_to_json(x->out, d, l);
    if (rc != 0) { x->err = 1; return 1; }
    x->n++;
    return 0;
}

/* Handles one request; returns 0 to keep the connection, -1 to close it. */
static int serve_one(int fd, buf_t *resp) {
    uint8_t hdr[4];
    if (read_full(fd, hdr, 4) != 0) return -1;
    uint32_t n = hdr[0] | hdr[1] << 8 | hdr[2] << 16 | (uint32_t)hdr[3] << 24;
    if (n == 0 || n > MAX_REQ) { reply_error(fd, resp, "request length out of range"); return -1; }
    char *req = malloc(n);
    if (!req) return -1;
    json_doc *doc = NULL;
    buf_t fj = { 0 };
    bson_t filter = { 0 }, sort, proj;
    int rc = -1;
    char err[160] = "";
    if (read_full(fd, (uint8_t *)req, n) != 0) goto out;
    if (json_parse(req, n, &doc) != 0) { rc = reply_error(fd, resp, "invalid JSON") ? -1 : 0; goto out; }
    const json_val *root = json_root(doc), *f = json_obj_get(root, "filter"), *lim = json_obj_get(root, "limit"),
                   *so = json_obj_get(root, "sort");
    double limit = 100;
    str_t sv;
    int newest = 1;
    if (!f || json_typeof(f) != JSON_OBJ) { snprintf(err, sizeof err, "filter must be an object"); goto bad; }
    if (lim && (json_get_num(lim, &limit) != 0 || limit < 1 || limit > 500)) { snprintf(err, sizeof err, "limit must be 1..500"); goto bad; }
    if (so) {
        if (json_get_str(so, &sv) != 0) sv.n = 0;
        if (sv.n == 6 && !memcmp(sv.p, "oldest", 6)) newest = 0;
        else if (sv.n != 6 || memcmp(sv.p, "newest", 6)) { snprintf(err, sizeof err, "sort must be newest or oldest"); goto bad; }
    }
    if (dump(&fj, f) != 0) { snprintf(err, sizeof err, "out of memory"); goto bad; }
    if (nosql_filter_build((const char *)fj.p, fj.len, &filter, err, sizeof err) != 0) goto bad;

    bson_init(&sort); bson_init(&proj);
    bson_append_int32(&sort, "received_at", newest ? -1 : 1);
    bson_append_int32(&proj, "body", 0);
    bson_append_int32(&proj, "token", 0);
    int prc = bson_finish(&sort);
    if (prc == 0) prc = bson_finish(&proj);
    mongo_conn *c = prc == 0 ? dbpool_get(2000) : NULL;
    buf_reset(resp);
    evctx x = { resp, 0, 0 };
    if (c) {
        prc = buf_append(resp, "\0\0\0\0{\"events\":[", sizeof "\0\0\0\0{\"events\":[" - 1);
        if (prc == 0) prc = mongo_find_ex(c, "events", &filter, &sort, &proj, (int64_t)limit, 5000, ev_cb, &x);
        if (prc == 0 && !x.err) prc = buf_append(resp, "]}", 2);
        if (prc != 0 || x.err) siem_log("dbsock: query failed: %s", prc ? strerror(-prc) : "out of memory");
        dbpool_put(c, !mongo_is_open(c));
    }
    bson_free(&sort); bson_free(&proj);
    if (!c || prc != 0 || x.err) { rc = reply_error(fd, resp, c ? "query failed" : "database unavailable") ? -1 : 0; goto out; }
    rc = send_frame(fd, resp);
    goto out;
bad:
    rc = reply_error(fd, resp, err[0] ? err : "bad request") ? -1 : 0;
out:
    json_free(doc);
    buf_free(&fj);
    bson_free(&filter);
    free(req);
    return rc;
}

static void *conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    buf_t resp = { 0 };
    struct timeval tv = { .tv_sec = IO_SEC };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0)
        while (!g_stop && serve_one(fd, &resp) == 0) {}
    buf_free(&resp);
    close(fd);
    atomic_fetch_sub(&g_conns, 1);
    return NULL;
}

static void *accept_thread(void *arg) {
    (void)arg;
    while (!g_stop) {
        struct pollfd p = { .fd = g_fd, .events = POLLIN };
        if (poll(&p, 1, 200) <= 0) continue;
        int fd = accept4(g_fd, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) continue;
        struct ucred cr;
        socklen_t cl = sizeof cr;
        pthread_t t;
        int ok = getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0 && cr.uid == geteuid();
        if (!ok || atomic_fetch_add(&g_conns, 1) >= MAX_CONNS) {
            if (ok) atomic_fetch_sub(&g_conns, 1);
            close(fd);
            continue;
        }
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &a, conn_thread, (void *)(intptr_t)fd) != 0) { atomic_fetch_sub(&g_conns, 1); close(fd); }
        pthread_attr_destroy(&a);
    }
    return NULL;
}

int dbsock_start(const char *path) {
    if (!path || !*path) return 0;   /* disabled */
    if (g_fd >= 0) return -EALREADY;
    size_t pl = strlen(path);
    if (pl >= sizeof g_path) return -ENAMETOOLONG;
    memcpy(g_path, path, pl + 1);
    char dir[sizeof g_path];
    memcpy(dir, path, pl + 1);
    char *sl = strrchr(dir, '/');
    if (sl) {
        if (sl == dir) sl++;
        *sl = 0;
        struct stat st;
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) return -errno;
        if (lstat(dir, &st) != 0) return -errno;
        if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
            siem_log("dbsock: %s must be a real directory owned by us with mode 0700", dir);
            return -EPERM;
        }
    }
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    memcpy(sa.sun_path, path, pl + 1);
    struct stat ss;
    if (lstat(path, &ss) == 0) {
        if (!S_ISSOCK(ss.st_mode)) { siem_log("dbsock: %s exists and is not a socket", path); return -EEXIST; }
        if (unlink(path) != 0) return -errno;
    } else if (errno != ENOENT) return -errno;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    mode_t old = umask(0177);   /* socket is created 0600: no window */
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 ? 0 : -errno;
    umask(old);
    if (rc == 0 && chmod(path, 0600) != 0) rc = -errno;
    if (rc == 0 && listen(fd, MAX_CONNS) != 0) rc = -errno;
    g_stop = 0;
    g_fd = fd;
    if (rc == 0) { int e = pthread_create(&g_acc, NULL, accept_thread, NULL); rc = e ? -e : 0; }
    if (rc != 0) { g_fd = -1; close(fd); unlink(path); return rc; }
    siem_log("dbsock: listening on %s", path);
    return 0;
}

void dbsock_stop(void) {
    if (g_fd < 0) return;
    g_stop = 1;
    pthread_join(g_acc, NULL);
    for (int i = 0; i < 100 && atomic_load(&g_conns) > 0; i++) usleep(100000);   /* handlers time out after IO_SEC */
    close(g_fd);
    g_fd = -1;
    unlink(g_path);
}
