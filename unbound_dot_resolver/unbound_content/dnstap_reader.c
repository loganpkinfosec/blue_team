/*
 * dnstap_reader.c -- drain Unbound's dnstap log and ship each client response
 * to the SIEM webhook.
 *
 * One-shot (entrypoint.sh reruns it every few seconds): reads
 * /var/log/unbound/dnstap.json (one JSON object per line, written by the
 * `dnstap -j` collector), empties it, pulls response_time / query_address
 * out of every record plus the query, answers and DNSSEC result from its
 * response_message, and POSTs them as JSON. If the webhook stops answering,
 * the undelivered lines are appended back to the log so the next run retries
 * them.
 *
 * Event sent per record (the raw response_message itself is not sent):
 *   {"response_time": "2026-09-23T16:05:12.507451Z",
 *    "query_address": "172.20.0.1",
 *    "query_name": "rapid7.com.", "query_type": "A", "status": "NOERROR",
 *    "dnssec": "insecure",
 *    "answers": ["rapid7.com.\t60\tIN\tA\t13.32.104.52"]}
 *
 * "dnssec" is unbound's validation result for the answer:
 *   secure    signatures validated from the root key down (the AD flag)
 *   insecure  the zone isn't signed, so there was nothing to validate
 *   failed    validation failed; "dnssec_reason" holds unbound's explanation
 *   unknown   no result to report (SERVFAIL, REFUSED, recheck got no reply)
 *
 * val-permissive-mode in unbound.conf hands failed answers to the client
 * looking exactly like unsigned ones, so the response can't show a failure.
 * The only record is unbound.log's "validation failure <name type IN>: why"
 * line (val-log-level: 2). Each run scans the lines added since the last one
 * and marks events for that name and type within FAIL_WINDOW of one failed.
 *
 * Unbound only sets AD when the client asked for DNSSEC (DO or AD bit), which
 * most stub resolvers don't. For those answers the name is asked again of the
 * local unbound with DO set -- normally a cache hit carrying the same result --
 * from CHECK_SOURCE, whose own dnstap records are dropped here.
 *
 * Environment:
 *   SIEM_WEBHOOK_URL     webhook endpoint (required; set in files/.env, which
 *                        is kept out of git)
 *   DNSTAP_FILE          default: /var/log/unbound/dnstap.json
 *   UNBOUND_LOG          default: /var/log/unbound/unbound.log
 *   DNSTAP_READER_STATE  default: /var/log/unbound/dnstap_reader.state
 *                        (how far unbound.log was scanned + recent failures)
 *   DNSSEC_CHECK_PORT    port the local unbound answers on, default: 53
 *
 * Build: gcc -O2 -Wall -Wextra -o dnstap_reader dnstap_reader.c -lcurl -lcjson
 */

#define _GNU_SOURCE             /* memrchr, memmem, strptime, timegm */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>
#include <curl/curl.h>

#define TEN_MB (10 * 1024 * 1024)
#define SIEM_TIMEOUT_SECS 10L
#define SIEM_MAX_ATTEMPTS 3

#define LOG_MAX_READ (16LL * 1024 * 1024)   /* most of unbound.log scanned per run */
#define FAIL_WINDOW 65          /* a failed answer is served from cache, unlogged,
                                 * for val-bogus-ttl (60s default) + slack */
#define FAIL_SLACK 5            /* log stamps are whole seconds */
#define FAIL_KEEP (24 * 3600)   /* remembered this long, for requeued events */
#define FAIL_MAX 10000
#define CHECK_SOURCE "127.0.0.2"
#define CHECK_SERVER "127.0.0.1"
#define CHECK_TIMEOUT_MS 1000
#define RECHECK_CACHE_MAX 4096

static const char dns_tap_file[] = "/var/log/unbound/dnstap.json";
static const char unbound_log_file[] = "/var/log/unbound/unbound.log";
static const char state_file[] = "/var/log/unbound/dnstap_reader.state";

struct dns_event {
    char *response_time;
    char *query_address;
    char *response_message;
    /* Pulled out of response_message by identify_type_of_record(); NULL when
     * the message has no such part. */
    char *query_name;
    char *query_type;           /* A, AAAA, TXT, ... as asked in the question */
    char *status;               /* NOERROR, NXDOMAIN, SERVFAIL, ... */
    cJSON *answers;             /* ANSWER SECTION, one dig-style line per record */
    int ad;                     /* AD flag: unbound validated the answer as secure */
    int do_bit;                 /* EDNS DO echoed: the client asked for DNSSEC */
    /* Set by classify_dnssec(). */
    const char *dnssec;         /* secure / insecure / failed / unknown */
    const char *dnssec_reason;  /* when failed; points into the failure list */
};

/* A name/type unbound failed to validate, logged from first to last (one
 * relog per val-bogus-ttl while it keeps being asked for). */
struct dnssec_failure {
    long long first, last;
    char *qname, *qtype, *reason;
};

struct failure_list {
    struct dnssec_failure *items;
    size_t len, cap;
    /* How far unbound.log has been scanned. */
    int have_log_pos;
    unsigned long long log_ino;
    long long log_off;
};

/* Names already rechecked this run, so each is asked of unbound once. */
struct recheck_cache {
    struct {
        char *qname, *qtype;
        int result;
    } *items;
    size_t len;
};

/* Read len bytes, at most TEN_MB per read() call. Returns the byte count
 * (short only at EOF) or -1. */
long long read_file(int fd, long long len, char *buffer){
    long long total_read = 0x00, n = 0x00;

    while (len > 0x00){
        n = read(fd, buffer + total_read, len > TEN_MB ? TEN_MB : len);
        if (n == -1){
            if (errno == EINTR)
                continue;
            perror("read");
            return -1;
        }
        if (n == 0){            /* EOF -- nothing left to read */
            break;
        }
        total_read += n;
        len -= n;
    }
    return total_read;
}

/* Size of the open file in bytes, or -1 if fstat fails. */
long long fetch_size(int fd){
    struct stat sb = {0x00};

    if (fstat(fd, &sb) == -1){
        perror("fstat");
        return -1;
    }
    return (long long)sb.st_size;
}

int open_file(const char *fname, int flags){
    int fd;

    fd = open(fname, flags);
    if (fd < 0){
        fprintf(stderr, "open %s: %s\n", fname, strerror(errno));
        return -1;
    }
    return fd;
}

/* Whole log in a NUL-terminated heap buffer (caller frees), length in
 * *out_len. NULL on error. */
char *read_dnstap(int fd, long long *out_len){
    long long file_size = 0x00, n = 0x00;
    char *buffer;

    file_size = fetch_size(fd);
    if (file_size < 0)
        return NULL;

    buffer = malloc(file_size + 1);
    if (buffer == NULL){
        perror("malloc");
        return NULL;
    }

    n = read_file(fd, file_size, buffer);
    if (n < 0){
        free(buffer);
        return NULL;
    }
    buffer[n] = '\0';
    *out_len = n;
    return buffer;
}

/* Append lines back onto the log. fd is O_APPEND, so they go after anything
 * the collector wrote since the truncate. */
int requeue_lines(int fd, const char *lines, long long len){
    long long n;

    while (len > 0){
        n = write(fd, lines, len);
        if (n == -1){
            if (errno == EINTR)
                continue;
            perror("requeue write");
            return -1;
        }
        lines += n;
        len -= n;
    }
    return 0;
}

/* Empty the log we just read, keeping the record the collector is midway
 * through writing. The collector holds the file open with O_APPEND (`>>` in
 * entrypoint.sh), so its next write lands at the new end of file instead of
 * leaving a hole -- right after the partial we put back, completing it.
 * Anything it appends between our read and the truncate is lost; that window
 * is only as long as the read. */
int clear_dnstap_logs(int fd, const char *partial, long long partial_len){
    if (ftruncate(fd, 0) == -1){
        perror("ftruncate");
        return -1;
    }
    if (partial_len > 0 && requeue_lines(fd, partial, partial_len) == -1)
        fprintf(stderr, "lost %lld-byte partial record\n", partial_len);
    return 0;
}

void free_event(struct dns_event *ev){
    free(ev->response_time);
    free(ev->query_address);
    free(ev->response_message);
    free(ev->query_name);
    free(ev->query_type);
    free(ev->status);
    cJSON_Delete(ev->answers);
}

/* Whether the space-separated list s[0..len) contains flag. */
int has_flag(const char *s, size_t len, const char *flag){
    const char *end = s + len;
    size_t n;

    while (s < end){
        while (s < end && *s == ' ')
            s++;
        for (n = 0; s + n < end && s[n] != ' '; n++)
            ;
        if (n > 0 && n == strlen(flag) && strncmp(s, flag, n) == 0)
            return 1;
        s += n;
    }
    return 0;
}

/* Fill ev's query_name / query_type / status / answers / ad / do_bit from
 * response_message. The collector renders it with miekg/dns, which copies
 * dig's layout:
 *
 *   ;; opcode: QUERY, status: NOERROR, id: 37667
 *   ;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
 *
 *   ;; OPT PSEUDOSECTION:
 *   ; EDNS: version 0; flags: do; udp: 1232
 *
 *   ;; QUESTION SECTION:
 *   ;rapid7.com.	IN	 A
 *
 *   ;; ANSWER SECTION:
 *   rapid7.com.	60	IN	A	13.32.104.52
 *
 * Answer lines are already in dig's presentation format for every type
 * (dotted-quad A, RFC 5952 AAAA, quoted and escaped TXT strings), so they are
 * kept verbatim. Returns -1 only if malloc fails. */
int identify_type_of_record(const char *response_message, struct dns_event *ev){
    const char *p, *eol;
    char *rr;
    size_t n;

    eol = response_message + strcspn(response_message, "\n");
    p = strstr(response_message, "status: ");
    if (p != NULL && p < eol){
        p += strlen("status: ");
        ev->status = strndup(p, strcspn(p, ",\n"));
        if (ev->status == NULL)
            return -1;
    }

    p = strstr(response_message, "\n;; flags:");
    if (p != NULL){
        p += strlen("\n;; flags:");
        ev->ad = has_flag(p, strcspn(p, ";\n"), "ad");
    }
    p = strstr(response_message, "\n; EDNS: ");    /* only if the client sent EDNS */
    if (p != NULL){
        eol = p + 1 + strcspn(p + 1, "\n");
        p = strstr(p, " flags:");
        if (p != NULL && p < eol){
            p += strlen(" flags:");
            ev->do_bit = has_flag(p, strcspn(p, ";\n"), "do");
        }
    }

    p = strstr(response_message, "\n;; QUESTION SECTION:\n;");
    if (p != NULL){
        p += strlen("\n;; QUESTION SECTION:\n;");
        n = strcspn(p, "\t\n");
        ev->query_name = strndup(p, n);
        if (ev->query_name == NULL)
            return -1;
        p += n;
        if (*p == '\t')         /* skip the class */
            p += 1 + strcspn(p + 1, "\t\n");
        if (*p == '\t'){
            p += 1 + strspn(p + 1, " ");        /* miekg/dns pads the type with a space */
            ev->query_type = strndup(p, strcspn(p, " \t\n"));
            if (ev->query_type == NULL)
                return -1;
        }
    }

    ev->answers = cJSON_CreateArray();
    if (ev->answers == NULL)
        return -1;
    p = strstr(response_message, "\n;; ANSWER SECTION:\n");
    if (p == NULL)
        return 0;               /* NODATA / NXDOMAIN: no answer section */
    p += strlen("\n;; ANSWER SECTION:\n");
    while (*p != '\0' && *p != '\n'){           /* a blank line ends the section */
        n = strcspn(p, "\n");
        rr = strndup(p, n);
        if (rr == NULL || !cJSON_AddItemToArray(ev->answers, cJSON_CreateString(rr))){
            free(rr);
            return -1;
        }
        free(rr);
        p += n;
        if (*p == '\n')
            p++;
    }
    return 0;
}

/* Parse one dnstap record into *ev (caller releases with free_event).
 * Returns -1 if the text isn't a MESSAGE record carrying all three fields. */
int parse_json(const char *json, size_t len, struct dns_event *ev){
    const cJSON *message;
    const char *type, *time, *query_address, *response_message;
    cJSON *root;
    int rc = -1;

    memset(ev, 0x00, sizeof(*ev));

    root = cJSON_ParseWithLength(json, len);
    if (root == NULL)
        return -1;

    type = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "type"));
    message = cJSON_GetObjectItemCaseSensitive(root, "message");
    time = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(message, "response_time"));
    if (time == NULL)           /* query-side messages carry query_time instead */
        time = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(message, "query_time"));
    query_address = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(message, "query_address"));
    response_message = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(message, "response_message"));

    if (type && strcmp(type, "MESSAGE") == 0 && time && query_address && response_message){
        ev->response_time = strdup(time);
        ev->query_address = strdup(query_address);
        ev->response_message = strdup(response_message);
        if (ev->response_time && ev->query_address && ev->response_message
                && identify_type_of_record(ev->response_message, ev) == 0)
            rc = 0;
        else
            free_event(ev);
    }

    cJSON_Delete(root);
    return rc;
}

/* dnstap's "2026-09-23T16:05:12.507451Z" as epoch seconds, -1 if unparseable. */
long long parse_rfc3339(const char *s){
    struct tm tm;

    memset(&tm, 0x00, sizeof(tm));
    if (strptime(s, "%Y-%m-%dT%H:%M:%S", &tm) == NULL)
        return -1;
    return (long long)timegm(&tm);
}

/* strndup that blanks tabs and newlines, the state file's separators. */
char *dup_field(const char *s, size_t n){
    char *d, *c;

    d = strndup(s, n);
    if (d == NULL)
        return NULL;
    for (c = d; *c != '\0'; c++)
        if (*c == '\t' || *c == '\n' || *c == '\r')
            *c = ' ';
    return d;
}

void free_failures(struct failure_list *fl){
    size_t i;

    for (i = 0; i < fl->len; i++){
        free(fl->items[i].qname);
        free(fl->items[i].qtype);
        free(fl->items[i].reason);
    }
    free(fl->items);
    fl->items = NULL;
    fl->len = fl->cap = 0;
}

int append_failure(struct failure_list *fl, long long first, long long last,
                   const char *qname, size_t qname_len, const char *qtype, size_t qtype_len,
                   const char *reason, size_t reason_len){
    struct dnssec_failure *items, *f;
    size_t cap;

    if (fl->len == fl->cap){
        cap = fl->cap ? fl->cap * 2 : 64;
        items = realloc(fl->items, cap * sizeof(*items));
        if (items == NULL){
            perror("realloc");
            return -1;
        }
        fl->items = items;
        fl->cap = cap;
    }
    f = &fl->items[fl->len];
    f->first = first;
    f->last = last;
    f->qname = dup_field(qname, qname_len);
    f->qtype = dup_field(qtype, qtype_len);
    f->reason = dup_field(reason, reason_len);
    if (f->qname == NULL || f->qtype == NULL || f->reason == NULL){
        free(f->qname);
        free(f->qtype);
        free(f->reason);
        return -1;
    }
    fl->len++;
    return 0;
}

/* A failure logged at t: extend the entry for the same name/type if this is
 * the same run of failures, otherwise start a new one. */
int record_failure(struct failure_list *fl, long long t,
                   const char *qname, size_t qname_len, const char *qtype, size_t qtype_len,
                   const char *reason, size_t reason_len){
    struct dnssec_failure *f;
    char *r;
    size_t i;

    for (i = 0; i < fl->len; i++){
        f = &fl->items[i];
        if (strlen(f->qname) != qname_len || strncasecmp(f->qname, qname, qname_len) != 0
                || strlen(f->qtype) != qtype_len || strncasecmp(f->qtype, qtype, qtype_len) != 0
                || t > f->last + FAIL_WINDOW || t < f->first - FAIL_WINDOW)
            continue;
        r = dup_field(reason, reason_len);
        if (r == NULL)
            return -1;
        free(f->reason);
        f->reason = r;
        if (t < f->first)
            f->first = t;
        if (t > f->last)
            f->last = t;
        return 0;
    }
    return append_failure(fl, t, t, qname, qname_len, qtype, qtype_len, reason, reason_len);
}

/* unbound's reason if qname/qtype failed validation around time t, else NULL. */
const char *match_failure(const struct failure_list *fl, const char *qname, const char *qtype, long long t){
    const struct dnssec_failure *f, *best = NULL;
    size_t i;

    for (i = 0; i < fl->len; i++){
        f = &fl->items[i];
        if (t >= f->first - FAIL_SLACK && t <= f->last + FAIL_WINDOW
                && strcasecmp(f->qname, qname) == 0 && strcasecmp(f->qtype, qtype) == 0
                && (best == NULL || f->last > best->last))
            best = f;
    }
    return best ? best->reason : NULL;
}

/* Record line if it is one of unbound's validation failures:
 *   Oct 06 17:05:28 unbound[1:1] info: validation failure <dnssec-failed.org. A IN>: no keys have a DS ...
 * ("[1791306433] unbound[1:1] ..." if log-time-ascii is off). Returns -1
 * only if malloc fails. */
int parse_failure_line(struct failure_list *fl, const char *line, size_t len, time_t now){
    static const char marker[] = " info: validation failure <";
    const char *p, *end = line + len, *qname, *qtype, *reason;
    size_t qname_len, qtype_len;
    struct tm tm, cur;
    long long t;

    /* The first " info: " is unbound's level tag; anything after it may be
     * client-supplied (query names in log-queries lines). */
    p = memmem(line, len, " info: ", strlen(" info: "));
    if (p == NULL || (size_t)(end - p) < strlen(marker) || memcmp(p, marker, strlen(marker)) != 0)
        return 0;

    if (line[0] == '['){
        t = strtoll(line + 1, NULL, 10);
    }
    else {
        /* Local time with no year: take this year, or last year if that
         * lands in the future (a January run reading December lines). */
        memset(&tm, 0x00, sizeof(tm));
        if (strptime(line, "%b %d %H:%M:%S", &tm) == NULL)
            return 0;
        localtime_r(&now, &cur);
        tm.tm_year = cur.tm_year;
        tm.tm_isdst = -1;
        t = mktime(&tm);
        if (t > (long long)now + 86400){
            tm.tm_year--;
            tm.tm_isdst = -1;
            t = mktime(&tm);
        }
    }

    qname = p + strlen(marker);
    for (qname_len = 0; qname + qname_len < end && qname[qname_len] != ' ' && qname[qname_len] != '>'; qname_len++)
        ;
    qtype = qname + qname_len + 1;
    if (qtype >= end || qtype[-1] != ' ')
        return 0;
    for (qtype_len = 0; qtype + qtype_len < end && qtype[qtype_len] != ' ' && qtype[qtype_len] != '>'; qtype_len++)
        ;
    reason = memchr(qtype, '>', end - qtype);
    if (reason == NULL || qname_len == 0 || qtype_len == 0)
        return 0;
    reason++;
    if (end - reason >= 2 && reason[0] == ':' && reason[1] == ' ')
        reason += 2;
    return record_failure(fl, t, qname, qname_len, qtype, qtype_len, reason, end - reason);
}

/* Pick up the validation failures one log file gained since the last run. */
int scan_log_file(const char *path, struct failure_list *fl, time_t now){
    struct stat sb;
    long long start, n;
    char *buf, *line, *nl, *last_nl;
    int fd, resumed;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1){
        if (errno != ENOENT)
            fprintf(stderr, "open %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &sb) == -1){
        perror("fstat");
        close(fd);
        return -1;
    }

    /* Resume where the last run stopped unless the log was replaced or
     * truncated since, and never scan more than LOG_MAX_READ in one go. */
    resumed = fl->have_log_pos && fl->log_ino == (unsigned long long)sb.st_ino && fl->log_off <= sb.st_size;
    start = resumed ? fl->log_off : 0;
    if (sb.st_size - start > LOG_MAX_READ){
        start = sb.st_size - LOG_MAX_READ;
        resumed = 0;
    }

    buf = malloc(sb.st_size - start + 1);
    if (buf == NULL){
        perror("malloc");
        close(fd);
        return -1;
    }
    n = lseek(fd, start, SEEK_SET) == -1 ? -1 : read_file(fd, sb.st_size - start, buf);
    close(fd);
    if (n < 0){
        free(buf);
        return -1;
    }
    buf[n] = '\0';

    fl->have_log_pos = 1;
    fl->log_ino = sb.st_ino;
    fl->log_off = start;
    last_nl = memrchr(buf, '\n', n);
    if (last_nl == NULL){       /* unbound is midway through a line */
        free(buf);
        return 0;
    }
    line = buf;
    if (!resumed && start > 0)  /* landed mid-line */
        line = memchr(buf, '\n', n) + 1;
    for (; line <= last_nl; line = nl + 1){
        nl = memchr(line, '\n', last_nl + 1 - line);
        if (parse_failure_line(fl, line, nl - line, now) == -1)
            break;
    }
    fl->log_off = start + (last_nl + 1 - buf);
    free(buf);
    return 0;
}

/* Scan unbound.log, first finishing unbound.log.1 if logrotate renamed the log
 * since the last run. While unbound hasn't reopened it yet, unbound.log is
 * missing and the saved position stays on unbound.log.1 for the next run. */
int scan_unbound_log(const char *path, struct failure_list *fl, time_t now){
    char rotated[PATH_MAX];
    struct stat sb;

    if (fl->have_log_pos
            && (stat(path, &sb) == -1 || fl->log_ino != (unsigned long long)sb.st_ino)
            && snprintf(rotated, sizeof(rotated), "%s.1", path) < (int)sizeof(rotated)
            && stat(rotated, &sb) == 0 && fl->log_ino == (unsigned long long)sb.st_ino)
        scan_log_file(rotated, fl, now);
    return scan_log_file(path, fl, now);
}

int newest_first(const void *a, const void *b){
    long long x = ((const struct dnssec_failure *)a)->last;
    long long y = ((const struct dnssec_failure *)b)->last;

    return (x < y) - (x > y);
}

/* Forget failures older than FAIL_KEEP, and all but the newest FAIL_MAX. */
void prune_failures(struct failure_list *fl, time_t now){
    size_t i, kept = 0;

    for (i = 0; i < fl->len; i++){
        if (fl->items[i].last + FAIL_WINDOW + FAIL_KEEP < (long long)now){
            free(fl->items[i].qname);
            free(fl->items[i].qtype);
            free(fl->items[i].reason);
        }
        else
            fl->items[kept++] = fl->items[i];
    }
    fl->len = kept;
    if (fl->len > FAIL_MAX){
        qsort(fl->items, fl->len, sizeof(*fl->items), newest_first);
        for (i = FAIL_MAX; i < fl->len; i++){
            free(fl->items[i].qname);
            free(fl->items[i].qtype);
            free(fl->items[i].reason);
        }
        fl->len = FAIL_MAX;
    }
}

/* State file, one tab-separated record per line:
 *   log   <inode> <offset>                          how far unbound.log was scanned
 *   fail  <first> <last> <qname> <qtype> <reason>   a recent validation failure
 * A missing file is an empty state. */
int load_dnssec_state(const char *path, struct failure_list *fl){
    char *line = NULL, *rest, *field[6];
    size_t cap = 0;
    ssize_t n;
    FILE *f;
    int nf;

    f = fopen(path, "re");
    if (f == NULL){
        if (errno == ENOENT)
            return 0;
        fprintf(stderr, "open %s: %s\n", path, strerror(errno));
        return -1;
    }
    while ((n = getline(&line, &cap, f)) > 0){
        if (line[n - 1] == '\n')
            line[n - 1] = '\0';
        rest = line;
        for (nf = 0; nf < 6 && rest != NULL; nf++)
            field[nf] = strsep(&rest, "\t");
        if (nf == 3 && strcmp(field[0], "log") == 0){
            fl->have_log_pos = 1;
            fl->log_ino = strtoull(field[1], NULL, 10);
            fl->log_off = strtoll(field[2], NULL, 10);
        }
        else if (nf == 6 && strcmp(field[0], "fail") == 0){
            if (append_failure(fl, strtoll(field[1], NULL, 10), strtoll(field[2], NULL, 10),
                               field[3], strlen(field[3]), field[4], strlen(field[4]),
                               field[5], strlen(field[5])) == -1)
                break;
        }
    }
    free(line);
    fclose(f);
    return 0;
}

/* Write the state to a temp file and rename it over the old one. */
int save_dnssec_state(const char *path, const struct failure_list *fl){
    char tmp[PATH_MAX];
    size_t i;
    FILE *f;

    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    f = fopen(tmp, "we");
    if (f == NULL){
        fprintf(stderr, "open %s: %s\n", tmp, strerror(errno));
        return -1;
    }
    if (fl->have_log_pos)
        fprintf(f, "log\t%llu\t%lld\n", fl->log_ino, fl->log_off);
    for (i = 0; i < fl->len; i++)
        fprintf(f, "fail\t%lld\t%lld\t%s\t%s\t%s\n", fl->items[i].first, fl->items[i].last,
                fl->items[i].qname, fl->items[i].qtype, fl->items[i].reason);
    if ((ferror(f) | fclose(f)) != 0 || rename(tmp, path) == -1){
        fprintf(stderr, "write %s: %s\n", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* RR type mnemonic, as miekg/dns prints it, to its number; 0 if unknown. */
unsigned rrtype_number(const char *type){
    static const struct {
        const char *name;
        unsigned num;
    } types[] = {
        {"A", 1}, {"NS", 2}, {"CNAME", 5}, {"SOA", 6}, {"PTR", 12}, {"HINFO", 13},
        {"MX", 15}, {"TXT", 16}, {"RP", 17}, {"AAAA", 28}, {"LOC", 29},
        {"SRV", 33}, {"NAPTR", 35}, {"CERT", 37}, {"DNAME", 39}, {"DS", 43},
        {"SSHFP", 44}, {"IPSECKEY", 45}, {"RRSIG", 46}, {"NSEC", 47},
        {"DNSKEY", 48}, {"NSEC3", 50}, {"NSEC3PARAM", 51}, {"TLSA", 52},
        {"SMIMEA", 53}, {"CDS", 59}, {"CDNSKEY", 60}, {"OPENPGPKEY", 61},
        {"ZONEMD", 63}, {"SVCB", 64}, {"HTTPS", 65}, {"SPF", 99}, {"ANY", 255},
        {"URI", 256}, {"CAA", 257},
    };
    unsigned long n;
    char *end;
    size_t i;

    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
        if (strcasecmp(type, types[i].name) == 0)
            return types[i].num;
    if (strncasecmp(type, "TYPE", 4) == 0){     /* RFC 3597: TYPE65534 */
        n = strtoul(type + 4, &end, 10);
        if (end != type + 4 && *end == '\0' && n > 0 && n <= 65535)
            return (unsigned)n;
    }
    return 0;
}

/* Presentation-format name ("www.example.com.", with \DDD and \X escapes)
 * to wire format. out needs 256 bytes. Returns the wire length or -1. */
int encode_name(const char *name, unsigned char *out){
    size_t pos = 1, len_at = 0;
    unsigned c;

    out[0] = 0;
    if (strcmp(name, ".") == 0)
        return 1;
    while (*name != '\0'){
        if (*name == '.'){
            if (out[len_at] == 0 || pos >= 255)
                return -1;              /* empty label */
            len_at = pos++;
            out[len_at] = 0;
            name++;
            continue;
        }
        if (*name == '\\'){
            name++;
            if (isdigit((unsigned char)name[0]) && isdigit((unsigned char)name[1])
                    && isdigit((unsigned char)name[2])){
                c = (name[0] - '0') * 100 + (name[1] - '0') * 10 + (name[2] - '0');
                if (c > 255)
                    return -1;
                name += 3;
            }
            else if (*name != '\0')
                c = (unsigned char)*name++;
            else
                return -1;
        }
        else
            c = (unsigned char)*name++;
        if (out[len_at] == 63 || pos >= 254)
            return -1;
        out[pos++] = (unsigned char)c;
        out[len_at]++;
    }
    if (out[len_at] != 0)       /* no trailing dot: terminate with the root label */
        out[pos++] = 0;
    return (int)pos;
}

/* Ask the local unbound for qname/qtype with the DNSSEC OK bit set, as a
 * DNSSEC-aware client would. Returns 1 if unbound set AD (validated secure),
 * 0 if it answered without AD, -1 if there was no usable answer. */
int dnssec_recheck(const char *qname, const char *qtype, unsigned short port){
    /* OPT record: root owner, type 41, 1232-byte UDP size, DO bit, no options */
    static const unsigned char opt[] = {0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0};
    unsigned char q[12 + 256 + 4 + sizeof(opt)], r[1232];
    struct sockaddr_in src, dst;
    struct pollfd pfd;
    unsigned type, id;
    int fd, n, len, rc = -1;
    ssize_t got;

    type = rrtype_number(qtype);
    if (type == 0)
        return -1;
    n = encode_name(qname, q + 12);
    if (n < 0)
        return -1;

    id = (unsigned)random() & 0xffff;
    q[0] = id >> 8;
    q[1] = id & 0xff;
    q[2] = 0x01;                /* RD */
    q[3] = 0x00;
    q[4] = 0;
    q[5] = 1;                   /* one question */
    memset(q + 6, 0, 4);        /* no answer / authority records */
    q[10] = 0;
    q[11] = 1;                  /* one additional: the OPT record */
    len = 12 + n;
    q[len++] = type >> 8;
    q[len++] = type & 0xff;
    q[len++] = 0;
    q[len++] = 1;               /* class IN */
    memcpy(q + len, opt, sizeof(opt));
    len += sizeof(opt);

    memset(&src, 0x00, sizeof(src));
    src.sin_family = AF_INET;
    inet_pton(AF_INET, CHECK_SOURCE, &src.sin_addr);
    memset(&dst, 0x00, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    inet_pton(AF_INET, CHECK_SERVER, &dst.sin_addr);

    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd == -1)
        return -1;
    if (bind(fd, (struct sockaddr *)&src, sizeof(src)) == -1
            || connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == -1
            || send(fd, q, len, 0) != len)
        goto out;

    pfd.fd = fd;
    pfd.events = POLLIN;
    while (poll(&pfd, 1, CHECK_TIMEOUT_MS) == 1){
        got = recv(fd, r, sizeof(r), 0);
        if (got < 0)
            break;              /* e.g. ECONNREFUSED: nothing listening */
        if (got < 12 || ((unsigned)r[0] << 8 | r[1]) != id || !(r[2] & 0x80))
            continue;           /* runt, stale or not a response */
        if ((r[3] & 0x0f) == 0 || (r[3] & 0x0f) == 3)   /* NOERROR / NXDOMAIN */
            rc = (r[3] & 0x20) != 0;
        break;
    }
out:
    close(fd);
    return rc;
}

void free_recheck_cache(struct recheck_cache *cache){
    size_t i;

    for (i = 0; i < cache->len; i++){
        free(cache->items[i].qname);
        free(cache->items[i].qtype);
    }
    free(cache->items);
}

/* Set ev->dnssec, and ev->dnssec_reason for a failure; see the header comment. */
void classify_dnssec(struct dns_event *ev, const struct failure_list *fl,
                     struct recheck_cache *cache, unsigned short check_port, long long *rechecked){
    size_t i;
    int result;

    if (ev->ad){
        ev->dnssec = "secure";
        return;
    }
    if (ev->query_name == NULL || ev->query_type == NULL){
        ev->dnssec = "unknown";
        return;
    }
    ev->dnssec_reason = match_failure(fl, ev->query_name, ev->query_type, parse_rfc3339(ev->response_time));
    if (ev->dnssec_reason != NULL){
        ev->dnssec = "failed";
        return;
    }
    if (ev->status == NULL || (strcmp(ev->status, "NOERROR") != 0 && strcmp(ev->status, "NXDOMAIN") != 0)){
        ev->dnssec = "unknown";
        return;
    }
    if (ev->do_bit){            /* the client asked and unbound didn't set AD */
        ev->dnssec = "insecure";
        return;
    }

    for (i = 0; i < cache->len; i++)
        if (strcasecmp(cache->items[i].qname, ev->query_name) == 0
                && strcasecmp(cache->items[i].qtype, ev->query_type) == 0)
            break;
    if (i < cache->len)
        result = cache->items[i].result;
    else {
        result = dnssec_recheck(ev->query_name, ev->query_type, check_port);
        (*rechecked)++;
        if (cache->items == NULL)
            cache->items = calloc(RECHECK_CACHE_MAX, sizeof(*cache->items));
        if (cache->items != NULL && cache->len < RECHECK_CACHE_MAX){
            cache->items[cache->len].qname = strdup(ev->query_name);
            cache->items[cache->len].qtype = strdup(ev->query_type);
            cache->items[cache->len].result = result;
            if (cache->items[cache->len].qname && cache->items[cache->len].qtype)
                cache->len++;
            else {
                free(cache->items[cache->len].qname);
                free(cache->items[cache->len].qtype);
            }
        }
    }
    ev->dnssec = result == 1 ? "secure" : result == 0 ? "insecure" : "unknown";
}

static size_t discard_body(char *ptr, size_t size, size_t nmemb, void *userdata){
    (void)ptr;
    (void)userdata;
    return size * nmemb;
}

/* POST one event, retrying with backoff. 0 once the webhook answers 2xx,
 * -1 if every attempt failed. */
int send_to_siem(CURL *curl, const struct dns_event *ev){
    CURLcode res;
    cJSON *obj;
    char *body;
    long status;
    int attempt, rc = -1;

    obj = cJSON_CreateObject();
    if (obj == NULL)
        return -1;
    cJSON_AddStringToObject(obj, "response_time", ev->response_time);
    cJSON_AddStringToObject(obj, "query_address", ev->query_address);
    if (ev->query_name != NULL)
        cJSON_AddStringToObject(obj, "query_name", ev->query_name);
    if (ev->query_type != NULL)
        cJSON_AddStringToObject(obj, "query_type", ev->query_type);
    if (ev->status != NULL)
        cJSON_AddStringToObject(obj, "status", ev->status);
    cJSON_AddStringToObject(obj, "dnssec", ev->dnssec);
    if (ev->dnssec_reason != NULL)
        cJSON_AddStringToObject(obj, "dnssec_reason", ev->dnssec_reason);
    cJSON_AddItemReferenceToObject(obj, "answers", ev->answers);       /* ev keeps ownership */
    body = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    if (body == NULL)
        return -1;

    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);

    for (attempt = 1; attempt <= SIEM_MAX_ATTEMPTS; attempt++){
        res = curl_easy_perform(curl);
        if (res == CURLE_OK){
            status = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
            if (status >= 200 && status < 300){
                rc = 0;
                break;
            }
            fprintf(stderr, "siem: HTTP %ld (attempt %d/%d)\n", status, attempt, SIEM_MAX_ATTEMPTS);
        }
        else {
            fprintf(stderr, "siem: %s (attempt %d/%d)\n", curl_easy_strerror(res), attempt, SIEM_MAX_ATTEMPTS);
        }
        if (attempt < SIEM_MAX_ATTEMPTS)
            sleep(1u << (attempt - 1));     /* 1s, 2s */
    }

    cJSON_free(body);
    return rc;
}

int main(void){
    const char *path, *url, *log_path, *state_path, *port_str, *line, *nl, *last_nl, *complete_end;
    struct failure_list failures = {0x00};
    struct recheck_cache rechecks = {0x00};
    struct curl_slist *headers = NULL;
    struct dns_event ev;
    long long len = 0x00, sent = 0x00, skipped = 0x00, requeued = 0x00, rechecked = 0x00;
    unsigned short check_port = 53;
    CURL *curl = NULL;
    char *dnstap_data;
    time_t now;
    int fd, rc = 0;

    path = getenv("DNSTAP_FILE");
    if (path == NULL || *path == '\0')
        path = dns_tap_file;
    log_path = getenv("UNBOUND_LOG");
    if (log_path == NULL || *log_path == '\0')
        log_path = unbound_log_file;
    state_path = getenv("DNSTAP_READER_STATE");
    if (state_path == NULL || *state_path == '\0')
        state_path = state_file;
    port_str = getenv("DNSSEC_CHECK_PORT");
    if (port_str != NULL && atoi(port_str) > 0 && atoi(port_str) <= 65535)
        check_port = (unsigned short)atoi(port_str);
    url = getenv("SIEM_WEBHOOK_URL");
    if (url == NULL || *url == '\0'){
        fprintf(stderr, "SIEM_WEBHOOK_URL is not set\n");
        return 1;
    }

    /* O_APPEND only affects writes: reads still start at 0, and requeued
     * lines can't land at our stale pre-truncate offset. */
    fd = open_file(path, O_RDWR | O_APPEND);
    if (fd == -1)
        return 1;

    dnstap_data = read_dnstap(fd, &len);
    if (dnstap_data == NULL){
        close(fd);
        return 1;
    }

    /* Bytes after the last newline are a record the collector is still
     * writing. Without a complete line there's nothing to ship, so leave the
     * file alone and let the next run pick it up. */
    last_nl = memrchr(dnstap_data, '\n', len);
    if (last_nl == NULL){
        free(dnstap_data);
        close(fd);
        return 0;
    }
    complete_end = last_nl + 1;

    if (clear_dnstap_logs(fd, complete_end, dnstap_data + len - complete_end) == -1){
        free(dnstap_data);
        close(fd);
        return 1;
    }

    /* Scanned after the dnstap read, so any failure unbound logged before
     * answering a client in this batch is already there. */
    now = time(NULL);
    load_dnssec_state(state_path, &failures);
    scan_unbound_log(log_path, &failures, now);
    prune_failures(&failures, now);
    save_dnssec_state(state_path, &failures);
    srandom((unsigned)now ^ (unsigned)getpid());

    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl = curl_easy_init();
    headers = curl_slist_append(NULL, "Content-Type: application/json");
    if (curl == NULL || headers == NULL){
        fprintf(stderr, "curl init failed\n");
        requeue_lines(fd, dnstap_data, complete_end - dnstap_data);
        rc = 1;
        goto out;
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, SIEM_TIMEOUT_SECS);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_body);

    for (line = dnstap_data; line < complete_end; line = nl + 1){
        nl = memchr(line, '\n', complete_end - line);
        if (nl == line)
            continue;           /* blank line */

        if (parse_json(line, nl - line, &ev) == -1){
            fprintf(stderr, "skipping unparseable %lld-byte line\n", (long long)(nl - line));
            skipped++;
            continue;
        }
        if (strcmp(ev.query_address, CHECK_SOURCE) == 0){
            free_event(&ev);    /* our own dnssec_recheck(), not a client */
            continue;
        }
        /* The root NS set is static, public, and re-fetched constantly as
         * unbound primes; shipping it to the SIEM is redundant. Drop only the
         * normal NOERROR reply that carries it -- a SERVFAIL/empty root NS
         * answer is anomalous and still worth sending. cJSON_GetArraySize is
         * NULL-safe, so a missing answers array reads as 0 and is kept. */
        if (ev.query_name != NULL && strcmp(ev.query_name, ".") == 0
                && ev.query_type != NULL && strcasecmp(ev.query_type, "NS") == 0
                && ev.status != NULL && strcmp(ev.status, "NOERROR") == 0
                && cJSON_GetArraySize(ev.answers) > 0){
            free_event(&ev);
            continue;
        }
        classify_dnssec(&ev, &failures, &rechecks, check_port, &rechecked);

        if (send_to_siem(curl, &ev) == -1){
            /* Webhook is down: hand this line and everything after it back
             * rather than burning retries on each one. */
            free_event(&ev);
            if (requeue_lines(fd, line, complete_end - line) == 0){
                for (; line < complete_end; line = nl + 1){
                    nl = memchr(line, '\n', complete_end - line);
                    requeued++;
                }
            }
            rc = 1;
            break;
        }
        free_event(&ev);
        sent++;
    }

out:
    fprintf(stderr, "dnstap_reader: sent %lld, skipped %lld, requeued %lld, dnssec rechecks %lld\n",
            sent, skipped, requeued, rechecked);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    free_recheck_cache(&rechecks);
    free_failures(&failures);
    free(dnstap_data);
    close(fd);
    return rc;
}
