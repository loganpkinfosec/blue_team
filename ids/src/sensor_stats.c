/* ============================================================================
 * sensor_stats.c  -  loss accounting: counts every place a packet or flow can be lost   (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c or
 * network_telemtry_injestor.c after multi_thread.c (workers[]), and after
 * tcp_track.c where that's included (its tt_stats are reported only then);
 * don't compile it on its own.
 *
 *     ss_start(socket_fd, if_name, hostname);          // main(), after configure_network_tap(): starts the stats thread
 *     // capture loop:
 *     ss_wait_begin();                                 // right before recvfrom
 *     n = ss_frame(heap, recvfrom(fd, heap, MAX_PACKET_SIZE, MSG_TRUNC, NULL, NULL), MAX_PACKET_SIZE); // right after: counts it, clamps n
 *     ss_stall_begin(); ...; ss_stall_end(SS_ALERT);   // around anything on the capture thread that stops it reading
 *                                                      // (SS_ALERT, SS_RULE_REFRESH: ids.c; SS_FLOW_SEND: the injestor)
 *
 * Every SS_SECONDS the stats thread sends {"sensor_stats":{...}} on its own
 * WebSocket (nothing else may send on another thread's), and reconnects if the
 * server went away, so the stats survive what kills the other connections. Every count is
 * cumulative since start: a lost stats message loses nothing.
 *
 * If packets were dropped since the last check, the same thread first sends
 *     {"packet_loss_alert":{"host":..,"interface":..,"seconds":10,"dropped":57,
 *                           "nic":0,"softnet":0,"kernel":57,"queues":{"https":0,..}}}
 * dropped = the sum of the rest, all counted over the last "seconds". So at most one alert
 * every SS_SECONDS, however bad it gets, and none while nothing is lost. If it can't be
 * sent, the next one covers that time too.
 *
 * Where a packet or a flow can be lost, in the order it flows, and what counts it:
 *   nic      /proc/net/dev for the interface (this netns only). rx_dropped includes
 *            rx_missed_errors: the NIC's ring was full. softnet_dropped is
 *            /proc/net/softnet_stat: a CPU's backlog (netdev_max_backlog) overflowed, host-wide.
 *   kernel   PACKET_STATISTICS on the capture socket. drops = its receive buffer was full
 *            because the capture thread wasn't reading.
 *   capture  frames, truncated (bigger than the buffer: MSG_TRUNC gives the real length),
 *            ethertypes it doesn't parse (IPv6, VLAN-tagged), busy_pct = share of the time
 *            the capture thread was doing something other than waiting in recvfrom.
 *   stalls   per cause that blocks the capture thread: count, total and longest time, and
 *            the kernel drops while it ran. kernel drops not under a stall are
 *            other_kernel_drops: the capture loop couldn't keep up with the packet rate on its own.
 *   queues   per worker: dropped because its queue was full, malloc failed, or its thread never started
 *   tracker  (with tcp_track.c only) evictions, and flow records lost in a WebSocket send that failed
 *
 * Reading PACKET_STATISTICS resets it, so every read adds into ss_kernel. The capture
 * thread reads it as a stall begins and ends, so what the end read returns are the
 * stall's drops, and the stats thread skips its own read while one is in progress.
 * ========================================================================== */

#ifndef SENSOR_STATS_C
#define SENSOR_STATS_C

#include <stdint.h>
#include <stdio.h>          // snprintf, fopen
#include <string.h>
#include <errno.h>
#include <time.h>           // clock_gettime, clock_nanosleep
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <linux/if_packet.h> // PACKET_STATISTICS, struct tpacket_stats

#ifndef SS_SECONDS
#define SS_SECONDS 10
#endif
#define SS_HOST RULESET_PROVIDER_IP
#define SS_URI "/ids/websocket"
#ifndef POLLRDHUP
#define POLLRDHUP 0x2000 // the peer closed its side. poll.h only defines it with _GNU_SOURCE
#endif

enum { SS_ALERT, SS_RULE_REFRESH, SS_FLOW_SEND, SS_STALLS };
static const char* ss_stall_name[SS_STALLS] = { "alert_post", "rule_refresh", "flow_send" };

typedef struct ss_stall_stat {
	uint64_t count, total_ns, max_ns, kernel_drops;
} ss_stall_stat;

// capture thread writes these, the stats thread reads them: relaxed atomics, one writer
static struct {
	uint64_t frames, bytes, truncated, recv_errors, too_short;
	uint64_t ipv4, ipv6, vlan, arp, other_ethertype, bad_ipv4_header;
	uint64_t scanned, scan_ns, busy_ns, max_gap_ns; // max_gap_ns: the stats thread swaps it to 0 each report
	ss_stall_stat stall[SS_STALLS];
} ss_cap;

static struct { uint64_t packets, drops; } ss_kernel; // both threads add into these
static int ss_fd = -1;
static const char* ss_if;
static const char* ss_hostname;
static int ss_hold;                  // 1 during a stall: the capture thread is reading PACKET_STATISTICS
static uint64_t ss_stall_started, ss_last_frame;
static uint64_t ss_nic_base[4], ss_softnet_base, ss_started;
static int ss_rcvbuf;                // the capture socket's receive buffer, in bytes: how long a stall it can absorb

#define SS_SET(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#define SS_GET(x)    __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define SS_INC(x)    SS_SET(x, (x) + 1)  // one writer only
#define SS_ADD(x, v) SS_SET(x, (x) + (v))

static inline uint64_t ss_ns(void){
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

// PACKET_STATISTICS returns and resets the counts since the last read; tp_packets includes tp_drops. Returns the drops
static inline uint64_t ss_read_kernel(void){
	struct tpacket_stats st = {0};
	socklen_t len = sizeof(st);
	if (ss_fd < 0 || getsockopt(ss_fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) != 0){ return 0; }
	__atomic_fetch_add(&ss_kernel.packets, st.tp_packets, __ATOMIC_RELAXED);
	__atomic_fetch_add(&ss_kernel.drops, st.tp_drops, __ATOMIC_RELAXED);
	return st.tp_drops;
}

// /proc/net/dev for this netns: rx bytes packets errs drop fifo ...  -> out = {packets, errs, drop, fifo}
static inline int ss_read_nic(uint64_t out[4]){
	FILE* f = fopen("/proc/net/dev", "r");
	if (!f){ return -1; }
	char line[512];
	int found = -1;
	size_t iflen = strlen(ss_if);
	while (fgets(line, sizeof(line), f)){
		char* p = line;
		while (*p == ' '){ p++; }
		if (strncmp(p, ss_if, iflen) != 0 || p[iflen] != ':'){ continue; }
		unsigned long long bytes, v[4];
		if (sscanf(p + iflen + 1, "%llu %llu %llu %llu %llu", &bytes, &v[0], &v[1], &v[2], &v[3]) == 5){
			for (int k = 0; k < 4; k++){ out[k] = v[k]; }
			found = 0;
		}
		break;
	}
	fclose(f);
	return found;
}

// /proc/net/softnet_stat: one line per CPU, hex; the 2nd column is packets dropped because that CPU's backlog was full
static inline uint64_t ss_read_softnet(void){
	FILE* f = fopen("/proc/net/softnet_stat", "r");
	if (!f){ return 0; }
	uint64_t total = 0;
	unsigned int processed, dropped;
	char line[512];
	while (fgets(line, sizeof(line), f)){
		if (sscanf(line, "%x %x", &processed, &dropped) == 2){ total += dropped; }
	}
	fclose(f);
	return total;
}

// capture thread, right before recvfrom: what it did since the last frame was busy time
static inline void ss_wait_begin(void){
	if (!ss_last_frame){ return; }
	uint64_t gap = ss_ns() - ss_last_frame;
	SS_ADD(ss_cap.busy_ns, gap);
	if (gap > SS_GET(ss_cap.max_gap_ns)){ SS_SET(ss_cap.max_gap_ns, gap); }
}

// capture thread, right after recvfrom(..., MSG_TRUNC, ...): counts the frame. Returns n clamped to the buffer
static inline ssize_t ss_frame(unsigned char* frame, ssize_t n, ssize_t cap){
	int err = errno; // recvfrom's
	ss_last_frame = ss_ns();
	if (n < 0){
		if (err != EAGAIN && err != EINTR){ SS_INC(ss_cap.recv_errors); }
		ss_last_frame = 0; // idle, not busy
		return n;
	}
	SS_INC(ss_cap.frames);
	SS_ADD(ss_cap.bytes, n);
	if (n > cap){ SS_INC(ss_cap.truncated); n = cap; } // MSG_TRUNC returned the real length: only cap bytes are in the buffer
	if (n < 34){ SS_INC(ss_cap.too_short); }            // shorter than Ethernet + IPv4 headers
	if (n >= 14){
		int et = frame[12] << 8 | frame[13];
		if (et == 0x0800){ SS_INC(ss_cap.ipv4); }
		else if (et == 0x86DD){ SS_INC(ss_cap.ipv6); }
		else if (et == 0x8100 || et == 0x88A8 || et == 0x9100){ SS_INC(ss_cap.vlan); }
		else if (et == 0x0806){ SS_INC(ss_cap.arp); }
		else { SS_INC(ss_cap.other_ethertype); }
	}
	return n;
}

static inline void ss_scan_done(uint64_t started){
	SS_INC(ss_cap.scanned);
	SS_ADD(ss_cap.scan_ns, ss_ns() - started);
}

// capture thread: something is about to stop it reading packets
static inline void ss_stall_begin(void){
	SS_SET(ss_hold, 1);
	ss_read_kernel(); // drops before now aren't this stall's
	ss_stall_started = ss_ns();
}

static inline void ss_stall_end(int cause){
	uint64_t now = ss_ns(), took = now - ss_stall_started;
	ss_stall_stat* s = &ss_cap.stall[cause];
	SS_INC(s->count);
	SS_ADD(s->total_ns, took);
	if (took > s->max_ns){ SS_SET(s->max_ns, took); }
	SS_ADD(s->kernel_drops, ss_read_kernel()); // the buffer overflowed while nothing read it
	SS_SET(ss_hold, 0);
}

static inline int ss_build(char* b, int cap, uint64_t seq, uint64_t* busy_prev, uint64_t* at_prev){
	uint64_t now = ss_ns(), nic[4] = {0}, busy = SS_GET(ss_cap.busy_ns);
	int have_nic = ss_read_nic(nic) == 0;
	double busy_pct = now > *at_prev ? 100.0 * (double)(busy - *busy_prev) / (double)(now - *at_prev) : 0;
	*busy_prev = busy;
	*at_prev = now;

	uint64_t kdrops = SS_GET(ss_kernel.drops), attributed = 0;
	for (int k = 0; k < SS_STALLS; k++){ attributed += SS_GET(ss_cap.stall[k].kernel_drops); }

	int n = snprintf(b, cap, "{\"sensor_stats\":{\"host\":\"%s\",\"seq\":%llu,\"uptime_s\":%llu,\"interface\":\"%s\","
		"\"nic\":{\"rx_packets\":%llu,\"rx_errors\":%llu,\"rx_dropped\":%llu,\"rx_fifo_errors\":%llu,\"softnet_dropped\":%llu,\"available\":%s},"
		"\"kernel\":{\"packets\":%llu,\"drops\":%llu,\"rcvbuf\":%d},",
		ss_hostname, (unsigned long long)seq, (unsigned long long)((now - ss_started) / 1000000000ull), ss_if,
		(unsigned long long)(nic[0] - ss_nic_base[0]), (unsigned long long)(nic[1] - ss_nic_base[1]),
		(unsigned long long)(nic[2] - ss_nic_base[2]), (unsigned long long)(nic[3] - ss_nic_base[3]),
		(unsigned long long)(ss_read_softnet() - ss_softnet_base), have_nic ? "true" : "false",
		(unsigned long long)SS_GET(ss_kernel.packets), (unsigned long long)kdrops, ss_rcvbuf);
	n += snprintf(b + n, cap - n, "\"capture\":{\"frames\":%llu,\"bytes\":%llu,\"truncated\":%llu,\"recv_errors\":%llu,\"too_short\":%llu,"
		"\"ipv4\":%llu,\"ipv6\":%llu,\"vlan\":%llu,\"arp\":%llu,\"other_ethertype\":%llu,\"bad_ipv4_header\":%llu,"
		"\"scanned\":%llu,\"scan_ns\":%llu,\"busy_ns\":%llu,\"busy_pct\":%.1f,\"max_gap_us\":%llu},\"stalls\":{",
		(unsigned long long)SS_GET(ss_cap.frames), (unsigned long long)SS_GET(ss_cap.bytes), (unsigned long long)SS_GET(ss_cap.truncated),
		(unsigned long long)SS_GET(ss_cap.recv_errors), (unsigned long long)SS_GET(ss_cap.too_short),
		(unsigned long long)SS_GET(ss_cap.ipv4), (unsigned long long)SS_GET(ss_cap.ipv6), (unsigned long long)SS_GET(ss_cap.vlan),
		(unsigned long long)SS_GET(ss_cap.arp), (unsigned long long)SS_GET(ss_cap.other_ethertype), (unsigned long long)SS_GET(ss_cap.bad_ipv4_header),
		(unsigned long long)SS_GET(ss_cap.scanned), (unsigned long long)SS_GET(ss_cap.scan_ns), (unsigned long long)busy, busy_pct,
		(unsigned long long)(__atomic_exchange_n(&ss_cap.max_gap_ns, 0, __ATOMIC_RELAXED) / 1000)); // longest since the last report
	for (int k = 0; k < SS_STALLS; k++){
		ss_stall_stat* s = &ss_cap.stall[k];
		n += snprintf(b + n, cap - n, "\"%s\":{\"count\":%llu,\"total_ms\":%llu,\"max_ms\":%llu,\"kernel_drops\":%llu},", ss_stall_name[k],
			(unsigned long long)SS_GET(s->count), (unsigned long long)(SS_GET(s->total_ns) / 1000000), (unsigned long long)(SS_GET(s->max_ns) / 1000000),
			(unsigned long long)SS_GET(s->kernel_drops));
	}
	n += snprintf(b + n, cap - n, "\"other_kernel_drops\":%llu},\"queues\":{", (unsigned long long)(kdrops > attributed ? kdrops - attributed : 0));
	for (int i = 0; i < NUMBER_OF_WORKERS; i++){
		worker* w = &workers[i];
		n += snprintf(b + n, cap - n, "%s\"%s\":{\"running\":%s,\"posted\":%llu,\"dropped_full\":%llu,\"dropped_nomem\":%llu,\"dropped_no_thread\":%llu,\"depth\":%d,\"high_water\":%d,\"size\":%d}",
			i ? "," : "", w->name, w->running ? "true" : "false", (unsigned long long)SS_GET(w->posted), (unsigned long long)SS_GET(w->dropped_full),
			(unsigned long long)SS_GET(w->dropped_nomem), (unsigned long long)SS_GET(w->dropped_no_thread), SS_GET(w->count), SS_GET(w->high_water), WORKER_QUEUE_SIZE);
	}
	n += snprintf(b + n, cap - n, "}");
#ifdef TCP_TRACK_C
	n += snprintf(b + n, cap - n, ",\"tracker\":{\"packets\":%llu,\"icmp\":%llu,\"live\":%llu,\"records\":%llu,\"interim\":%llu,\"evicted\":%llu,"
		"\"evicted_half_open\":%llu,\"overflow\":%llu,\"messages_sent\":%llu,\"send_failures\":%llu,\"records_lost\":%llu,\"summaries_lost\":%llu}",
		(unsigned long long)SS_GET(tt_stats.packets), (unsigned long long)SS_GET(tt_stats.icmp), (unsigned long long)SS_GET(tt_stats.live),
		(unsigned long long)SS_GET(tt_stats.records), (unsigned long long)SS_GET(tt_stats.interim), (unsigned long long)SS_GET(tt_stats.evicted),
		(unsigned long long)SS_GET(tt_stats.evicted_half_open), (unsigned long long)SS_GET(tt_stats.overflow),
		(unsigned long long)SS_GET(tt_stats.messages_sent), (unsigned long long)SS_GET(tt_stats.send_failures),
		(unsigned long long)SS_GET(tt_stats.records_lost), (unsigned long long)SS_GET(tt_stats.summaries_lost));
#endif
	n += snprintf(b + n, cap - n, "}}");
	return n < cap ? n : -1;
}

// everywhere a packet can be dropped: the interface, a CPU's backlog, the capture socket, then each worker's queue
enum { SS_LOST_NIC, SS_LOST_SOFTNET, SS_LOST_KERNEL, SS_LOST_QUEUES, SS_LOST_PLACES = SS_LOST_QUEUES + NUMBER_OF_WORKERS };

// What was dropped since told[], the counts the server already knows about, as a packet_loss_alert in b. Returns its
// length, or 0 if nothing was. Fills lost[] with the counts now: copy it to told[] once the alert is sent
static inline int ss_loss_alert(char* b, int cap, uint64_t told[SS_LOST_PLACES], uint64_t lost[SS_LOST_PLACES], uint64_t seconds){
	uint64_t nic[4], since[SS_LOST_PLACES], total = 0;
	lost[SS_LOST_NIC] = ss_read_nic(nic) == 0 ? nic[2] : told[SS_LOST_NIC];
	lost[SS_LOST_SOFTNET] = ss_read_softnet();
	lost[SS_LOST_KERNEL] = SS_GET(ss_kernel.drops);
	for (int i = 0; i < NUMBER_OF_WORKERS; i++){
		worker* w = &workers[i];
		lost[SS_LOST_QUEUES + i] = SS_GET(w->dropped_full) + SS_GET(w->dropped_nomem) + SS_GET(w->dropped_no_thread);
	}
	for (int k = 0; k < SS_LOST_PLACES; k++){
		if (lost[k] < told[k]){ told[k] = lost[k]; } // the counter started over: the interface was reset
		since[k] = lost[k] - told[k];
		total += since[k];
	}
	if (!total){ return 0; }

	int n = snprintf(b, cap, "{\"packet_loss_alert\":{\"host\":\"%s\",\"interface\":\"%s\",\"seconds\":%llu,\"dropped\":%llu,"
		"\"nic\":%llu,\"softnet\":%llu,\"kernel\":%llu,\"queues\":{", ss_hostname, ss_if, (unsigned long long)seconds, (unsigned long long)total,
		(unsigned long long)since[SS_LOST_NIC], (unsigned long long)since[SS_LOST_SOFTNET], (unsigned long long)since[SS_LOST_KERNEL]);
	for (int i = 0; i < NUMBER_OF_WORKERS && n < cap; i++){
		n += snprintf(b + n, cap - n, "%s\"%s\":%llu", i ? "," : "", workers[i].name, (unsigned long long)since[SS_LOST_QUEUES + i]);
	}
	if (n < cap){ n += snprintf(b + n, cap - n, "}}}"); }
	return n < cap ? n : 0;
}

static inline void* ss_thread(void* arg){
	(void)arg;
	web_socket ws = { .fd = -1 };
	char buf[8192], alert[1024];
	uint64_t seq = 0, busy_prev = 0, at_prev = ss_ns();
	uint64_t told[SS_LOST_PLACES] = { [SS_LOST_NIC] = ss_nic_base[2], [SS_LOST_SOFTNET] = ss_softnet_base }, lost[SS_LOST_PLACES], told_at = at_prev;
	struct timespec next;
	clock_gettime(CLOCK_MONOTONIC, &next);
	for (;;){
		next.tv_sec += SS_SECONDS;
		while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR){}
		if (!SS_GET(ss_hold)){ ss_read_kernel(); } // during a stall the capture thread is reading it
		int n = ss_build(buf, sizeof(buf), ++seq, &busy_prev, &at_prev);
		if (n < 0){ continue; }
		if (ws.open){ // the first write after the server hangs up still succeeds, and an alert would be lost without an error: look first
			struct pollfd p = { .fd = ws.fd, .events = POLLRDHUP };
			poll(&p, 1, 0);
			if (p.revents & (POLLRDHUP | POLLHUP | POLLERR)){ web_socket_close(&ws); }
		}
		if (!ws.open && web_socket_connect(&ws, (unsigned char*)SS_HOST, (unsigned char*)SS_URI) != 0){ continue; } // counts are cumulative: the next one catches up
		uint64_t now = ss_ns();
		int alert_len = ss_loss_alert(alert, sizeof(alert), told, lost, (now - told_at + 500000000ull) / 1000000000ull);
		if (alert_len && web_socket_send(&ws, (unsigned char*)alert, alert_len) != 0){ web_socket_close(&ws); continue; } // told[] stays: the next alert includes these
		memcpy(told, lost, sizeof(told));
		told_at = now;
		if (web_socket_send(&ws, (unsigned char*)buf, n) != 0){ web_socket_close(&ws); }
	}
	return NULL;
}

static inline void ss_start(int socket_fd, const char* if_name, const char* hostname){
	ss_fd = socket_fd;
	ss_if = if_name;
	ss_hostname = hostname;
	ss_started = ss_ns();
	ss_read_kernel();                  // from now on
	ss_read_nic(ss_nic_base);
	ss_softnet_base = ss_read_softnet();
	socklen_t len = sizeof(ss_rcvbuf);
	getsockopt(socket_fd, SOL_SOCKET, SO_RCVBUF, &ss_rcvbuf, &len);
	pthread_t t;
	int err = pthread_create(&t, NULL, ss_thread, NULL);
	if (err != 0){ printf("Could not start the sensor_stats thread: %s\n", strerror(err)); }
}

#endif // SENSOR_STATS_C
