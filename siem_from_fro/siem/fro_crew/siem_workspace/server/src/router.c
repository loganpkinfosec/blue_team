/* router.c — route table, fail-closed auth gate, static file handler. OWNER: crew-1.
 * router_add() is NOT thread-safe: register all routes before net_run(). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "router.h"
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

/* Provided by crew-3 (auth.c). Weak: if absent, ROUTE_AUTH routes deny (fail closed). */
extern int auth_check(const http_req *req) __attribute__((weak));

#define MAX_ROUTES 64
#define STATIC_MAX_FILE (1u << 20)   /* L7: web/ assets are ~40 KB */

typedef struct { int method; const char *path; size_t plen; int flags; http_handler h; } route_t;
static route_t g_routes[MAX_ROUTES];
static int g_nroutes;
static char g_root[PATH_MAX];
static size_t g_root_len;

int router_add(int method, const char *path, int flags, http_handler h) {
    if (!path || path[0] != '/' || !h || method < HTTP_GET || method > HTTP_HEAD) return -EINVAL;
    if (g_nroutes >= MAX_ROUTES) return -ENOSPC;
    route_t *r = &g_routes[g_nroutes++];
    r->method = method; r->path = path; r->plen = strlen(path); r->flags = flags; r->h = h;
    return 0;
}

int router_set_web_root(const char *dir) {
    char tmp[PATH_MAX];
    if (!realpath(dir, tmp)) return -errno;
    size_t n = strlen(tmp);
    if (n == 0 || n >= sizeof g_root - 1) return -ENAMETOOLONG;
    memcpy(g_root, tmp, n + 1);
    g_root_len = n;
    return 0;
}

static const char *mime_for(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    static const struct { const char *ext, *mime; } T[] = {
        { ".html", "text/html; charset=utf-8" }, { ".js", "application/javascript; charset=utf-8" },
        { ".css", "text/css; charset=utf-8" }, { ".svg", "image/svg+xml" }, { ".ico", "image/x-icon" },
        { ".png", "image/png" }, { ".json", "application/json; charset=utf-8" },
        { ".txt", "text/plain; charset=utf-8" }, { ".woff2", "font/woff2" },
    };
    for (size_t i = 0; i < SIEM_ARRAY_LEN(T); i++)
        if (strcmp(dot, T[i].ext) == 0) return T[i].mime;
    return "application/octet-stream";
}

static int not_found(http_resp *resp) { return resp_error(resp, 404, "not_found", "not found"); }

static int serve_static(const http_req *req, http_resp *resp) {
    if (!g_root_len) return not_found(resp);
    const char *rel = req->path.p;
    size_t rl = req->path.n;
    if (rl == 1) { rel = "/index.html"; rl = 11; }
    /* no dotfiles / hidden segments, no trailing slash (no dir listing) */
    if (rel[rl - 1] == '/') return not_found(resp);
    for (size_t i = 0; i + 1 < rl; i++)
        if (rel[i] == '/' && rel[i + 1] == '.') return not_found(resp);
    char cand[PATH_MAX], real[PATH_MAX];
    if (g_root_len + rl >= sizeof cand) return not_found(resp);
    memcpy(cand, g_root, g_root_len);
    memcpy(cand + g_root_len, rel, rl);
    cand[g_root_len + rl] = '\0';
    if (!realpath(cand, real)) return not_found(resp);
    size_t rn = strlen(real);
    if (rn <= g_root_len || memcmp(real, g_root, g_root_len) != 0 || real[g_root_len] != '/') return not_found(resp);
    int fd = open(real, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return not_found(resp);
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); return not_found(resp); }
    if ((uintmax_t)st.st_size > STATIC_MAX_FILE) { close(fd); return resp_error(resp, 500, "too_large", "file too large"); }
    size_t sz = (size_t)st.st_size, got = 0;
    int rc = buf_reserve(&resp->body, sz);
    if (rc) { close(fd); return rc; }
    while (got < sz) {
        ssize_t r = read(fd, resp->body.p + got, sz - got);
        if (r < 0) { if (errno == EINTR) continue; close(fd); buf_reset(&resp->body); return -EIO; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    resp->body.len = got;
    resp->status = 200;
    resp->content_type = mime_for(real);
    return 0;
}

int router_dispatch(const http_req *req, http_resp *resp) {
    const route_t *best = NULL;
    size_t best_len = 0;
    int path_hit = 0;
    for (int i = 0; i < g_nroutes; i++) {
        const route_t *r = &g_routes[i];
        int exact = req->path.n == r->plen && memcmp(req->path.p, r->path, r->plen) == 0;
        int pre = (r->flags & ROUTE_PREFIX) && req->path.n >= r->plen && memcmp(req->path.p, r->path, r->plen) == 0;
        if (!exact && !pre) continue;
        path_hit = 1;
        int m_ok = r->method == req->method || (r->method == HTTP_GET && req->method == HTTP_HEAD);
        if (!m_ok) continue;
        size_t score = exact ? SIZE_MAX : r->plen;
        if (!best || score > best_len) { best = r; best_len = score; }
    }
    int rc;
    if (best) {
        if (best->flags & ROUTE_AUTH) {
            int a = auth_check ? auth_check(req) : 0;
            if (a < 0) return resp_error(resp, 403, "forbidden_origin", "cross-origin request refused");
            if (!a) return resp_error(resp, 401, "unauthorized", "authentication required");
        }
        rc = best->h(req, resp);
        if (rc < 0) { buf_reset(&resp->body); buf_reset(&resp->extra); resp->nextra = 0; return resp_error(resp, 500, "internal", "internal error"); }
        if (!resp->status) resp->status = 200;
        return 0;
    }
    if (path_hit) return resp_error(resp, 405, "method_not_allowed", "method not allowed");
    int is_api = (req->path.n >= 5 && memcmp(req->path.p, "/api/", 5) == 0) ||
                 (req->path.n >= 6 && memcmp(req->path.p, "/hook/", 6) == 0);
    if (!is_api && (req->method == HTTP_GET || req->method == HTTP_HEAD)) {
        rc = serve_static(req, resp);
        if (rc < 0) { buf_reset(&resp->body); buf_reset(&resp->extra); resp->nextra = 0; return resp_error(resp, 500, "internal", "internal error"); }
        return 0;
    }
    return not_found(resp);
}
