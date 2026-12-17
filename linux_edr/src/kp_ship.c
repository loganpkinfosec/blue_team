/* ============================================================================
 * kp_ship.c  -  sends kp.ko's JSON lines to the SIEM over a WebSocket   (written by Claude)
 *
 * kp.ko (kp.c) prints each event as one JSON line in the kernel log. This
 * reads them from /dev/kmsg and sends each, as is, as one WebSocket text
 * message to $WEBHOOK_URI: a SIEM webhook whose transport is "websocket",
 * wss://<host>[:port]/hook/<token>. A kernel module can't use OpenSSL, so
 * the TLS and the WebSocket are out here, in web_socket.c (the IDS's client).
 *
 *     sudo WEBHOOK_URI='wss://gaia:8080/hook/<token>' WEBHOOK_CA=/path/to/gaia.crt build/kp_ship
 *
 *   WEBHOOK_URI  required. wss:// only: the lines carry argv, paths and bytes written.
 *   WEBHOOK_CA   optional. PEM file the server's cert must chain to (the SIEM's is
 *                self-signed: deploy/certs/gaia.crt). Unset: the system's CAs.
 *
 * Root (or CAP_SYSLOG): kernel.dmesg_restrict=1 keeps /dev/kmsg from everyone
 * else. Run it in the host's pid namespace: it knows its own lines by its pid.
 * It logs to stderr (the journal, under systemd), never with the token.
 *
 * Which lines: the kernel's own (facility 0: a process that writes to
 * /dev/kmsg can't claim it, so it can't slip a line in), that are one JSON
 * object starting {"event":". kp.c's other messages, such as
 * "register_kprobes failed", stay in dmesg.
 *
 * Delivery. The SIEM answers every message, in order. A line is done when
 * its answer comes back. Up to SHIP_WINDOW lines wait for theirs, and after
 * a reconnect they are sent again: a line may arrive twice, but a dropped
 * connection loses none. An answer of "database unavailable" (503) gets the
 * same: reconnect, send again. Any other refusal is logged here and the line
 * dropped. SHIP_STATE keeps the first kernel log record not yet done, so a
 * restart carries on from there. The kernel's log is a fixed-size ring, and
 * records it overwrote before they were read can't be sent: their number
 * goes instead, as {"event":"error","host":...,"error":"lines lost",
 * "ts_ns":...,"lost":N}. N counts every record lost, kp.ko's or not.
 *
 * Its own syscalls. Each TLS write here is an inet_sendmsg, which kp.ko logs
 * as a "send" line, which would be sent, which is another send... so lines
 * about this process (send, read, write, mmap, io_uring_setup with its tgid)
 * are not sent. They are still in dmesg.
 *
 * Build: make ship (build/kp_ship). Test: make test-ship (no root, no kp.ko).
 * ========================================================================== */

#define _GNU_SOURCE // memmem
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

#include "web_socket.c"

#ifndef SHIP_KMSG
#define SHIP_KMSG "/dev/kmsg"            // make test-ship points this at a pipe
#endif
#ifndef SHIP_STATE
#define SHIP_STATE "/run/kp_ship.state"  // tmpfs: gone at reboot, as are the kernel log's record numbers
#endif
#define SHIP_WINDOW 256        // lines sent and not yet answered. Their answers (~60 bytes each) fit in our socket's receive buffer, so the server never stalls writing them while we stall writing to it
#define SHIP_LINE_MAX 2048     // kp.c's lines are at most 1000 bytes (EDR_JSON_MAX)
#define SHIP_RECORD_MAX 8192   // the most /dev/kmsg hands out per record; a smaller read() gets EINVAL
#define SHIP_PING_SECS 30      // ping after this long without a word from the server ...
#define SHIP_DEAD_SECS 90      // ... and give up on the connection after this long
#define SHIP_BACKOFF_MAX 30    // most seconds between connection attempts
#define SHIP_DRAIN_SECS 3      // on SIGTERM, how long to wait for the last answers

typedef struct ship_line {
	uint64_t from;   // once this line is answered, and the lines before it, every record before this one is done
	uint64_t seq;    // its kernel log record, for our log
	size_t len;
	char text[SHIP_LINE_MAX];
} ship_line;

static ship_line ship_q[SHIP_WINDOW];   // in record order; answered lines leave from the head
static unsigned ship_head, ship_count;
static unsigned ship_sent;              // of ship_count, how many went out on this connection: after a reconnect, none
static uint64_t ship_next;              // the next record to read
static int ship_have_next;              // 0 until the first record, unless SHIP_STATE gave one
static uint64_t ship_saved = UINT64_MAX;// what SHIP_STATE holds
static int ship_state_warned;
static char ship_boot[64];              // /proc/sys/kernel/random/boot_id: record numbers start over at each boot
static char ship_host[512];             // ,"host":"<nodename>" for the lines this writes itself
static pid_t ship_self;
static unsigned long long ship_accepted, ship_refused;
static volatile sig_atomic_t ship_stop;
static int ship_fatal;

// the first record not yet done
static uint64_t ship_done(void){
	return ship_count ? ship_q[ship_head].from : ship_next;
}

static int ship_hex(unsigned char c){
	if (c >= '0' && c <= '9'){ return c - '0'; }
	if (c >= 'a' && c <= 'f'){ return c - 'a' + 10; }
	if (c >= 'A' && c <= 'F'){ return c - 'A' + 10; }
	return -1;
}

// a /dev/kmsg record is "<prio>,<seq>,<usec>,<flags>[,...];<text>\n" and then its " KEY=value\n" lines.
// 0 with prio, seq and where the text starts, or -1. r is NUL-terminated
static int ship_record_head(const char* r, unsigned* prio, uint64_t* seq, const char** text){
	char* e;
	unsigned long p = strtoul(r, &e, 10);
	if (e == r || *e != ','){ return -1; }
	const char* s = e + 1;
	unsigned long long q = strtoull(s, &e, 10);
	if (e == s || *e != ','){ return -1; }
	const char* t = strchr(e, ';');
	if (!t){ return -1; }
	*prio = p;
	*seq = q;
	*text = t + 1;
	return 0;
}

// the kernel wrote every byte of the text below 0x20, above 0x7e and '\' as \xNN: undo that, up to the text's '\n'.
// Its length, or -1 (a bad escape, or no room for it and a 0x00 in size bytes)
static long ship_unescape(const char* t, char* out, size_t size){
	size_t o = 0;
	for (; *t && *t != '\n'; t++){
		unsigned char c = *t;
		if (c == '\\'){
			int hi, lo;
			if (t[1] != 'x' || (hi = ship_hex(t[2])) < 0 || (lo = ship_hex(t[3])) < 0){ return -1; }
			c = hi << 4 | lo;
			t += 3;
		}
		if (o + 1 >= size){ return -1; }
		out[o++] = c;
	}
	out[o] = 0x00;
	return o;
}

// kp.c's: one JSON object, printable ASCII only (it escapes every other byte itself)
static int ship_is_kp_line(const char* t, size_t n){
	static const char head[] = "{\"event\":\"";
	if (n < sizeof(head) || memcmp(t, head, sizeof(head) - 1) != 0 || t[n - 1] != '}'){ return 0; }
	for (size_t i = 0; i < n; i++){
		if ((unsigned char)t[i] < 0x20 || (unsigned char)t[i] > 0x7E){ return 0; }
	}
	return 1;
}

// a line about one of this process's own syscalls (see "Its own syscalls" above)
static int ship_is_own_line(const char* t){
	static const char* const kinds[] = { "send", "read", "write", "mmap", "io_uring_setup" };
	const char* ev = t + 10; // after {"event":"
	size_t el = strcspn(ev, "\"");
	int kind = 0;
	for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++){
		if (strlen(kinds[k]) == el && memcmp(ev, kinds[k], el) == 0){ kind = 1; }
	}
	if (!kind){ return 0; }
	// the first one is the line's own: the fields before it are numbers, fixed names, and "host", whose " are escaped
	const char* p = strstr(t, ",\"tgid\":");
	if (!p){ return 0; }
	char* e;
	long tgid = strtol(p + 8, &e, 10);
	return e != p + 8 && tgid == ship_self;
}

// callers make room first: ship_record() pushes two at most
static void ship_push(uint64_t from, uint64_t seq, const char* text, size_t len){
	ship_line* l = &ship_q[(ship_head + ship_count) % SHIP_WINDOW];
	l->from = from;
	l->seq = seq;
	l->len = len;
	memcpy(l->text, text, len);
	ship_count++;
}

// records first..last were overwritten before we read them
static void ship_lost(uint64_t first, uint64_t last){
	char t[SHIP_LINE_MAX];
	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);
	int n = snprintf(t, sizeof(t), "{\"event\":\"error\"%s,\"error\":\"lines lost\",\"ts_ns\":%llu,\"lost\":%llu}",
		ship_host, (unsigned long long)now.tv_sec * 1000000000ULL + now.tv_nsec, (unsigned long long)(last - first + 1));
	ship_push(first, first, t, n);
	fprintf(stderr, "kp_ship: kernel log records %llu to %llu were overwritten before they were read\n",
		(unsigned long long)first, (unsigned long long)last);
}

// one record from /dev/kmsg, NUL-terminated
static void ship_record(const char* r){
	static char text[SHIP_LINE_MAX];
	unsigned prio;
	uint64_t seq;
	const char* t;

	if (ship_record_head(r, &prio, &seq, &t) != 0){ return; }       // not /dev/kmsg's format
	if (!ship_have_next){ ship_next = seq; ship_have_next = 1; }    // first start this boot: from the oldest record the kernel still has
	if (seq < ship_next){ return; }                                 // done before a restart
	if (seq > ship_next){ ship_lost(ship_next, seq - 1); }

	long len = ship_unescape(t, text, sizeof(text));
	if ((prio >> 3) == 0 && len > 0 && ship_is_kp_line(text, len) && !ship_is_own_line(text)){
		ship_push(seq, seq, text, len);
	}
	ship_next = seq + 1;
}

// "<boot_id> <first record not done>\n", written whole and renamed into place
static void ship_state_save(void){
	if (!ship_have_next || !ship_boot[0]){ return; }
	uint64_t next = ship_done();
	if (next == ship_saved){ return; }

	char b[128];
	int n = snprintf(b, sizeof(b), "%s %llu\n", ship_boot, (unsigned long long)next);
	int fd = open(SHIP_STATE ".tmp", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
	int ok = fd >= 0 && write(fd, b, n) == n;
	if (fd >= 0 && close(fd) != 0){ ok = 0; }
	if (ok && rename(SHIP_STATE ".tmp", SHIP_STATE) == 0){
		ship_saved = next;
		return;
	}
	if (!ship_state_warned){
		fprintf(stderr, "kp_ship: can't write %s: %s (a restart will send some lines again)\n", SHIP_STATE, strerror(errno));
		ship_state_warned = 1;
	}
}

static void ship_state_load(void){
	FILE* f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f){
		if (!fgets(ship_boot, sizeof(ship_boot), f)){ ship_boot[0] = 0x00; }
		ship_boot[strcspn(ship_boot, "\n")] = 0x00;
		fclose(f);
	}
	if (!ship_boot[0]){
		fprintf(stderr, "kp_ship: no boot_id, so no %s: a restart will send some lines again\n", SHIP_STATE);
		return;
	}
	f = fopen(SHIP_STATE, "r");
	if (!f){ return; }
	char id[64];
	unsigned long long next;
	if (fscanf(f, "%63s %llu", id, &next) == 2 && strcmp(id, ship_boot) == 0){ // another boot's numbers mean nothing now
		ship_next = next;
		ship_have_next = 1;
		ship_saved = next;
	}
	fclose(f);
}

// ,"host":"<nodename>", escaped as kp.c escapes it: uname()'s nodename is kp.c's "host" on the host itself
static void ship_host_init(void){
	struct utsname u;
	if (uname(&u) != 0){ return; } // its lines go without "host", as kp.c's did before it had one
	size_t o = snprintf(ship_host, sizeof(ship_host), ",\"host\":\"");
	for (const unsigned char* s = (const unsigned char*)u.nodename; *s; s++){
		if (*s == '"' || *s == '\\'){ o += snprintf(ship_host + o, sizeof(ship_host) - o, "\\%c", *s); }
		else if (*s < 0x20 || *s > 0x7E){ o += snprintf(ship_host + o, sizeof(ship_host) - o, "\\u%04x", *s); }
		else { ship_host[o++] = *s; }
	}
	ship_host[o++] = '"';
	ship_host[o] = 0x00;
}

// the SIEM's answer to the oldest line on this connection
static int ship_answer(void* arg, unsigned char* m, size_t n){
	web_socket* ws = arg;
	if (ship_sent == 0){
		snprintf(ws->err, sizeof(ws->err), "the server answered a message we didn't send");
		return -1;
	}
	ship_line* l = &ship_q[ship_head];
	if (memmem(m, n, "\"status\":\"accepted\"", 19)){
		ship_accepted++;
	}
	else if (memmem(m, n, "\"db_unavailable\"", 16)){ // stored nothing: send it again
		snprintf(ws->err, sizeof(ws->err), "the SIEM's database is unavailable (503)");
		return -1;
	}
	else {
		ship_refused++;
		fprintf(stderr, "kp_ship: the SIEM refused record %llu: %.*s\n", (unsigned long long)l->seq, n > 200 ? 200 : (int)n, (char*)m);
	}
	ship_head = (ship_head + 1) % SHIP_WINDOW;
	ship_count--;
	ship_sent--;
	return 0;
}

// one connection's life. -1 when it fails, 0 on a stop
static int ship_pump(web_socket* ws, int kmsg){
	static char rec[SHIP_RECORD_MAX + 1];
	time_t stop_at = 0, saved_at = 0;
	int pinged = 0;

	for (;;){
		time_t now = web_socket_now();

		// whatever this connection hasn't had yet: new lines, and after a reconnect the unanswered ones again
		for (; ship_sent < ship_count; ship_sent++){
			ship_line* l = &ship_q[(ship_head + ship_sent) % SHIP_WINDOW];
			if (web_socket_queue(ws, WEB_SOCKET_TEXT, (unsigned char*)l->text, l->len) != 0){ return -1; }
		}
		if (ws->out_len && web_socket_flush(ws) != 0){ return -1; }

		if (ship_stop){
			if (!stop_at){ stop_at = now; }
			if (ship_count == 0 || now - stop_at >= SHIP_DRAIN_SECS){ return 0; }
		}
		if (now - ws->rx_at < SHIP_PING_SECS){ pinged = 0; }
		if (now - ws->rx_at >= SHIP_DEAD_SECS){
			snprintf(ws->err, sizeof(ws->err), "no word from the server for %d seconds", SHIP_DEAD_SECS);
			return -1;
		}
		if (now - ws->rx_at >= SHIP_PING_SECS && !pinged){
			if (web_socket_queue(ws, WEB_SOCKET_PING, NULL, 0) != 0 || web_socket_flush(ws) != 0){ return -1; }
			pinged = 1;
		}
		if (now != saved_at){
			ship_state_save();
			saved_at = now;
		}

		struct pollfd p[2] = { { .fd = ws->fd, .events = POLLIN }, { .fd = kmsg, .events = POLLIN } };
		int nfds = !ship_stop && ship_count + 2 <= SHIP_WINDOW ? 2 : 1; // room for a line, and a "lines lost" before it
		int r;
		if (SSL_pending(ws->ssl) > 0){ // already decrypted: poll() can't see it
			p[0].revents = POLLIN;
			p[1].revents = 0;
			r = 1;
		}
		else {
			r = poll(p, nfds, 1000);
		}
		if (r < 0 && errno != EINTR){
			snprintf(ws->err, sizeof(ws->err), "poll: %s", strerror(errno));
			return -1;
		}
		if (r <= 0){ continue; }

		if (p[0].revents && web_socket_read(ws, ship_answer, ws) != 0){ return -1; }
		if (nfds == 2 && p[1].revents){
			while (ship_count + 2 <= SHIP_WINDOW){
				ssize_t n = read(kmsg, rec, SHIP_RECORD_MAX);
				if (n > 0){
					rec[n] = 0x00;
					ship_record(rec);
					continue;
				}
				if (n == 0){ ship_stop = 1; break; }                    // /dev/kmsg never ends; make test-ship's pipe does
				if (errno == EPIPE){ continue; }                        // records were overwritten under us: the gap in seq says how many
				if (errno == EAGAIN || errno == EINTR){ break; }
				fprintf(stderr, "kp_ship: reading %s: %s\n", SHIP_KMSG, strerror(errno));
				ship_stop = 1;
				ship_fatal = 1;
				break;
			}
		}
	}
}

static void ship_on_signal(int sig){
	(void)sig;
	ship_stop = 1;
}

#ifndef SHIP_NO_MAIN // test_kp_ship.c has its own
int main(void){
	static web_socket ws;
	web_socket_uri u;
	const char* uri = getenv("WEBHOOK_URI");
	const char* ca = getenv("WEBHOOK_CA");

	if (!uri || !*uri){
		fprintf(stderr, "kp_ship: set WEBHOOK_URI, e.g. WEBHOOK_URI='wss://gaia:8080/hook/<token>'\n");
		return 2;
	}
	if (web_socket_parse_uri(uri, &u) != 0){
		fprintf(stderr, "kp_ship: WEBHOOK_URI must be wss://host[:port]/path (TLS only, no user@)\n");
		return 2;
	}
	if (ca && !*ca){ ca = NULL; }

	struct sigaction sa = { .sa_handler = ship_on_signal }; // no SA_RESTART: poll() and sleep() return at once
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	ship_self = getpid();
	ship_host_init();
	ship_state_load();

	int kmsg = open(SHIP_KMSG, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (kmsg < 0){
		fprintf(stderr, "kp_ship: %s: %s%s\n", SHIP_KMSG, strerror(errno), errno == EPERM || errno == EACCES ? " (needs root, or CAP_SYSLOG)" : "");
		return 1;
	}
	if (access("/sys/module/kp", F_OK) != 0){ fprintf(stderr, "kp_ship: kp.ko isn't loaded: waiting for its lines\n"); }
	fprintf(stderr, "kp_ship: sending kp.ko's lines to %s:%s (pid %d)\n", u.host, u.port, (int)ship_self);

	int backoff = 1;
	while (!ship_stop){
		unsigned long long accepted = ship_accepted;
		if (web_socket_connect(&ws, &u, ca) == 0){
			fprintf(stderr, "kp_ship: connected%s\n", ship_count ? ", sending the unanswered lines again" : "");
			ship_sent = 0;
			if (ship_pump(&ws, kmsg) != 0){ fprintf(stderr, "kp_ship: %s:%s: %s\n", u.host, u.port, ws.err); }
			web_socket_close(&ws);
		}
		else {
			fprintf(stderr, "kp_ship: %s:%s: %s%s\n", u.host, u.port, ws.err,
				strstr(ws.err, " 404") ? " (is the token right, and the webhook's transport websocket?)" : "");
		}
		if (ship_accepted != accepted){ backoff = 1; } // it worked for a while: this is a fresh failure
		if (ship_stop){ break; }
		fprintf(stderr, "kp_ship: trying again in %d s\n", backoff);
		sleep(backoff);
		backoff = backoff * 2 > SHIP_BACKOFF_MAX ? SHIP_BACKOFF_MAX : backoff * 2;
	}

	ship_state_save();
	fprintf(stderr, "kp_ship: stopped: %llu lines accepted, %llu refused, %u unanswered (sent at the next start)\n",
		ship_accepted, ship_refused, ship_count);
	close(kmsg);
	return ship_fatal;
}
#endif
