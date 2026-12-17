/* dbsock_test.c — framing, validation and socket permissions of the query socket. No mongo needed:
 * the pool points at a dead port, so only the error paths are exercised. */
#include "dbpool.h"
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static int dial(const char *path) {
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    return fd;
}

static int send_len(int fd, uint32_t n, const char *body) {
    uint8_t h[4] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24) };
    if (write(fd, h, 4) != 4) return -1;
    return body && write(fd, body, n) != (ssize_t)n ? -1 : 0;
}

/* Reads one reply frame into out (NUL-terminated); returns its length or -1 (EOF/timeout). */
static int recv_frame(int fd, char *out, size_t cap) {
    uint8_t h[4];
    if (read(fd, h, 4) != 4) return -1;
    size_t n = h[0] | h[1] << 8 | h[2] << 16 | (size_t)h[3] << 24, got = 0;
    if (n >= cap) return -1;
    while (got < n) { ssize_t r = read(fd, out + got, n - got); if (r <= 0) return -1; got += (size_t)r; }
    out[n] = 0;
    return (int)n;
}

static void ask(const char *path, const char *req, const char *want) {
    char r[512];
    int fd = dial(path);
    CHECK(fd >= 0 && send_len(fd, (uint32_t)strlen(req), req) == 0 && recv_frame(fd, r, sizeof r) > 0 && strstr(r, want));
    if (fd >= 0 && !strstr(r, want)) fprintf(stderr, "  req %s -> %s\n", req, r);
    if (fd >= 0) close(fd);
}

int main(void) {
    char dir[] = "/tmp/dbsock_test_XXXXXX", path[64];
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    snprintf(path, sizeof path, "%s/s.sock", dir);
    mongo_cfg bad = { "127.0.0.1", 1, "", "", "admin", "siem", 500 };
    CHECK(dbpool_init(&bad, 1) == 0);
    CHECK(dbsock_start(path) == 0);

    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600);

    ask(path, "{", "invalid JSON");
    ask(path, "{\"filter\":5}", "filter must be an object");
    ask(path, "{\"filter\":{},\"limit\":9999}", "limit must be 1..500");
    ask(path, "{\"filter\":{},\"sort\":\"x\"}", "sort must be");
    ask(path, "{\"filter\":{\"$where\":\"1\"}}", "$where");
    ask(path, "{\"filter\":{\"category\":\"network\"}}", "database unavailable");   /* valid → reaches the pool */

    char r[256];
    int fd = dial(path);   /* oversize: error, then the server closes */
    CHECK(fd >= 0 && send_len(fd, 65 * 1024, NULL) == 0 && recv_frame(fd, r, sizeof r) > 0 && strstr(r, "out of range"));
    CHECK(fd >= 0 && recv_frame(fd, r, sizeof r) < 0);
    if (fd >= 0) close(fd);

    dbsock_stop();
    CHECK(stat(path, &st) != 0);
    dbpool_fini();
    rmdir(dir);
    if (fails) { printf("dbsock_test: %d FAILED\n", fails); return 1; }
    puts("dbsock_test: all passed");
    return 0;
}
