/* ============================================================================
 * tcp_track.c  -  TCP connection tracking: one record per connection, one summary per scanner   (written by Claude)
 *
 * Import file: every function is static inline. #include it after
 * web_socket_reconnect.c (it sends with web_socket_send_or_reconnect) and before multi_thread.c (TCP_TRACK_WORKER
 * calls its handlers); don't compile it on its own.
 *
 *     tcp_track_init(ws);                                               // once, in main(), before start_all_workers(). 0, or -1: no hash seed
 *     post_packet(&workers[TCP_TRACK_WORKER], (unsigned char*)l3);      // capture loop: every TCP and ICMP packet, from the IP header
 *
 * Everything runs on TCP_TRACK_WORKER's thread, so nothing is locked, and that
 * thread owns ws: nothing else may send on it. The worker calls
 * tcp_track_worker_tick() after each packet and once a second when none come,
 * so connections still expire on a quiet network.
 * tcp_track_packet / tcp_track_icmp / tcp_track_tick take the clock as an argument so the test can fake it.
 *
 * What goes out on ws (every message fits rulesrv_websocket.py's MAX_MSG):
 *   {"connections":[...]}     a connection that got past the handshake, once it ends, plus an
 *                             "outcome":"active" record every 60 s while it's busy (cumulative counts).
 *                             Batched: sent 5 s after the first record, or sooner when full.
 *                             Flags on each record, 0 or 1:
 *                               "resumed"           it idled out (or was evicted) and came back: this record carries on
 *                                                   from the earlier one with the same 4-tuple and time_started
 *                               "rst_spoofed"       a RST whose supposed sender kept talking after it: forged
 *                               "rst_ttl_mismatch"  a RST whose TTL didn't match its sender's other packets
 *                               "invalid_flags"     SYN+FIN, SYN+RST or FIN+RST on a connection already open
 *   {"scan_summaries":[...]}  every 60 s, one per source with failed attempts (outcomes before
 *                             TT_FAILURES) or fragments. distinct_dst_ports / distinct_dst_ips = set bits
 *                             in a 1024-bit bitmap: an estimate that saturates near 1024.
 *                             "src":"overflow" lumps in sources past TT_SOURCES / 2 (a spoofed-source flood).
 * Testing: make test-tcp, and python3 -I src/test_tcp_terminations.py (the Leviathan tcp_terminations pcaps)
 * ========================================================================== */

#ifndef TCP_TRACK_C
#define TCP_TRACK_C

#include <stdint.h>
#include <string.h>      // memset, memcpy
#include <stdio.h>       // snprintf
#include <arpa/inet.h>   // ntohs, inet_ntop
#include <sys/socket.h>  // AF_INET
#include <time.h>        // time
#include <sys/random.h>  // getrandom
#include <linux/ip.h>    // struct iphdr

#ifndef TT_MAX_CONNS
#define TT_MAX_CONNS (1u << 20)             // power of two. 80 bytes each = 80 MiB, paged in only as it fills
#endif
#define TT_HALF_OPEN_CAP (TT_MAX_CONNS / 4) // a sweep or SYN flood churns through these and never pushes out an established connection
#ifndef TT_TOMBSTONES
#define TT_TOMBSTONES (TT_MAX_CONNS / 4)    // power of two, at least 4. 8 bytes each = 2 MiB: connections that idled out, kept so they can come back
#endif
#define TT_TTL_SLACK 2                      // a RST further than this from its sender's TTL didn't come from its sender's stack
#define TT_SOURCES 4096                     // power of two
#define TT_MSG_MAX 60000                    // rulesrv_websocket.py drops a frame over 64 KiB
#define TT_BATCH_SECONDS 5
#define TT_SUMMARY_SECONDS 60
#define TT_INTERIM_SECONDS 60

#define TT_FIN 0x01 // TCP flag bits, byte 13 of the header
#define TT_SYN 0x02
#define TT_RST 0x04
#define TT_ACK 0x10

// PROBE: the first packet wasn't a SYN. A stealth probe, or a connection that was already open when we started, until both sides talk
// RESET_SUSPECT: closed by a RST whose TTL didn't match its sender. Like CLOSED, but held longer for its sender to talk past it
enum { TT_FREE, TT_SYN_SEEN, TT_SYNACK_SEEN, TT_PROBE, TT_ESTABLISHED, TT_CLOSING, TT_CLOSED, TT_RESET_SUSPECT, TT_STATES };
// one timeout per state, so each state's list stays oldest-first. CLOSED lingers so a close's stragglers don't open a fake new connection
// 35 s, not 30: Linux (tcp_syn_retries=6) waits 32 s before its last SYN, and that retry is still the same attempt
static const int32_t tt_timeout[TT_STATES] = { [TT_SYN_SEEN] = 35, [TT_SYNACK_SEEN] = 35, [TT_PROBE] = 35, [TT_ESTABLISHED] = 300, [TT_CLOSING] = 120, [TT_CLOSED] = 10, [TT_RESET_SUSPECT] = 60 };

// How it ended. The ones before TT_FAILURES never got going: they only bump their source's
// counters, so a /16 scan is one summary a minute, not millions of records.
enum {
	TT_NO_REPLY,            // SYN, then silence: filtered port, dead host
	TT_REJECTED,            // SYN, RST from resp: closed port
	TT_UNREACHABLE,         // SYN, ICMP unreachable: firewall REJECT, no route
	TT_HALF_OPEN_RESET,     // SYN, SYN/ACK, RST from orig: nmap -sS on an open port
	TT_HALF_OPEN_ABANDONED, // SYN, SYN/ACK, silence: a scanner that drops its own RSTs, a spoofed SYN flood
	TT_UNSOLICITED_SYNACK,  // SYN/ACK with no SYN before it, then a RST or silence: backscatter from a SYN flood spoofing the receiver.
	                        // Counted under the SYN/ACK's sender, so the host whose address was spoofed isn't taken for a scanner
	TT_CONNECT_THEN_RESET,  // handshake, RST from orig, no payload: nmap -sT, health checks
	TT_STEALTH_PROBE,       // first packet FIN, NULL, Xmas, FIN/ACK or bare ACK: -sF -sN -sX -sM -sA
	TT_INVALID_FLAGS,       // SYN+FIN, SYN+RST, FIN+RST: crafted, nmap -O
	TT_EVICTED_HALF_OPEN,   // pushed out by TT_HALF_OPEN_CAP
	TT_FAILURES,            // keep here: counts the ones above
	TT_CLOSED_FIN = TT_FAILURES, // FIN from both sides
	TT_FIN_THEN_RESET,      // FIN, then RST: app closed with unread data. Also both FINs, then a RST: one side had already given up (FIN_WAIT_2 timeout, a RST in TIME_WAIT)
	TT_RESET_BY_ORIG,
	TT_RESET_BY_RESP,
	TT_RESET_BY_BOTH,       // both sides aborted, the RSTs crossed
	TT_RESET_INJECTED,      // a forged RST (its supposed sender kept talking), and the other side believed it and dropped the connection: an on-path censor or IPS
	TT_HALF_CLOSED_TIMEOUT, // one FIN, then silence
	TT_IDLE_TIMEOUT,        // NAT dropped it, host died, mirror lost the FIN
	TT_EVICTED,             // table full: should stay near 0
	TT_ACTIVE,              // not over yet: the interim record
};
static const char* tt_outcome_name[] = { // same order as the enum
	"no_reply", "rejected", "unreachable", "half_open_reset", "half_open_abandoned", "unsolicited_synack", "connect_then_reset",
	"stealth_probe", "invalid_flags", "evicted", "closed_fin", "fin_then_reset", "reset_by_orig",
	"reset_by_resp", "reset_by_both", "reset_injected", "half_closed_timeout", "idle_timeout", "evicted", "active",
};
_Static_assert(sizeof(tt_outcome_name) / sizeof(tt_outcome_name[0]) == TT_ACTIVE + 1, "tt_outcome_name: one name per outcome, in enum order");

typedef struct tcp_conn {
	uint32_t ip[2];          // [0] originator, [1] responder; network order
	uint16_t port[2];        // network order
	uint8_t  state;
	uint8_t  outcome;        // what it gets reported as if it ends now
	uint8_t  flags_seen[2];  // every flag byte each side sent, OR'd together
	uint8_t  midstream;      // first packet wasn't a SYN
	char     history[12];    // S H A D F R, first time each happens; uppercase = orig, lowercase = resp. No 0x00 when full
	uint8_t  ttl[2];         // each side's TTL on its latest non-RST packet, 0 = none yet. These 3 bytes were padding
	uint8_t  bits;           // TT_B_*
	uint32_t pkts[2];
	uint64_t bytes[2];       // TCP payload
	uint32_t first_seen, last_seen, last_report;
	uint32_t lru_prev, lru_next, hash_next; // indexes into tt_tbl, 0 = none
} tcp_conn;                  // 80 bytes
_Static_assert(sizeof(tcp_conn) == 80, "tcp_conn grew past 80 bytes: the table is TT_MAX_CONNS of them");

#define TT_B_RST_DIR  0x01 // the side whose RST closed it: 0 orig, 1 resp. Must stay 0x01: it's OR'd in as dir
#define TT_B_RESET    0x02 // closed by that RST from ESTABLISHED or CLOSING, and still lingering: if its sender talks again, it was forged
#define TT_B_PENDING  0x04 // a forged RST was just proven: a RST as the other side's next packet means it believed it
#define TT_B_SPOOFED  0x08 // "rst_spoofed"
#define TT_B_TTL      0x10 // "rst_ttl_mismatch"
#define TT_B_INVALID  0x20 // "invalid_flags"
#define TT_B_RESUMED  0x40 // "resumed"

typedef struct tt_source {
	uint32_t ip, used;
	uint32_t count[TT_FAILURES];
	uint32_t fragments;
	uint64_t ports[16], ips[16]; // 1024-bit bitmaps of the dst ports and dst IPs it failed on
} tt_source;

typedef struct tt_batch {
	const char* key;
	int len;                     // 0 = nothing waiting
	int records;                 // in buf now: what a failed send loses
	uint32_t started;
	char buf[TT_MSG_MAX];
} tt_batch;

// Loss accounting, read by sensor_stats.c's thread: only this worker writes them, so a relaxed store is enough.
// All cumulative since start, so a lost stats message loses nothing.
typedef struct tt_stat {
	uint64_t packets, icmp;            // handed to tcp_track_packet / tcp_track_icmp
	uint64_t live;                     // connections in the table now
	uint64_t records, interim;         // connection records built: final, and "active" ones
	uint64_t evicted, evicted_half_open, overflow; // table full, half-open cap, sources past TT_SOURCES / 2
	uint64_t messages_sent, send_failures;
	uint64_t records_lost, summaries_lost; // in a batch whose send failed: these flows never reached the server
} tt_stat;
static tt_stat tt_stats;
#define TT_STAT(f, v) __atomic_store_n(&tt_stats.f, tt_stats.f + (v), __ATOMIC_RELAXED)

static tcp_conn tt_tbl[TT_MAX_CONNS];      // [0] unused so 0 can mean none
static uint32_t tt_bucket[TT_MAX_CONNS];
static uint32_t tt_head[TT_STATES], tt_tail[TT_STATES], tt_count[TT_STATES];
static uint32_t tt_free, tt_fresh = 1;     // freed entries, then ones never touched
static tt_source tt_srcs[TT_SOURCES + 1];  // the last one is "overflow"
static uint32_t tt_srcs_used, tt_window;
static tt_batch tt_conns = { .key = "connections" }, tt_scans = { .key = "scan_summaries" };
static uint64_t tt_seed[2];
static uint32_t tt_now;
static web_socket* tt_ws;

#define TT_AGE(t) ((int32_t)(tt_now - (t))) // signed: a clock stepped back doesn't expire everything at once

static inline uint32_t tt_hash(uint64_t a, uint64_t b){ // seeded, so nobody can precompute tuples that pile into one bucket
	uint64_t h = (a ^ tt_seed[0]) * 0x9E3779B97F4A7C15ull;
	h = (h ^ (h >> 29) ^ b ^ tt_seed[1]) * 0xBF58476D1CE4E5B9ull;
	return (uint32_t)(h >> 32);
}

static inline uint32_t tt_bucket_of(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp){
	uint64_t x = (uint64_t)s << 16 | sp, y = (uint64_t)d << 16 | dp;
	return (x < y ? tt_hash(x, y) : tt_hash(y, x)) & (TT_MAX_CONNS - 1); // sorted: both directions land in one bucket
}

// Tombstones: an ESTABLISHED or CLOSING connection that idles out (or is evicted) leaves its tuple here, so when
// it talks again (a keep-alive after 2 h, data after a long pause, the RST that finally ends it) it carries on as
// itself instead of opening a PROBE: no stealth_probe blamed on its client, no RST dropped for an unknown tuple.
// 4-way buckets, newest first. Connections expire in time order, so dropping the last slot drops the oldest.
// No chains, nothing to free: when the table is full the oldest are just forgotten.
typedef struct tt_tomb {
	uint32_t fp;         // fingerprint of orig -> resp, 0 = empty
	uint32_t first_seen; // becomes the resumed record's time_started, so the server can join the two
} tt_tomb;
static tt_tomb tt_tombs[TT_TOMBSTONES];
_Static_assert(TT_TOMBSTONES >= 4 && (TT_TOMBSTONES & (TT_TOMBSTONES - 1)) == 0, "TT_TOMBSTONES: a power of two, at least 4");

static inline tt_tomb* tt_tomb_bucket(uint64_t x, uint64_t y){ // sorted, like tt_bucket_of: both directions land in one bucket
	return &tt_tombs[((x < y ? tt_hash(x, y) : tt_hash(y, x)) & (TT_TOMBSTONES / 4 - 1)) * 4];
}

static inline uint32_t tt_tomb_fp(uint64_t orig, uint64_t resp){ // not sorted, so a hit says which side opened it. The salt keeps it apart from the bucket's hash
	uint32_t h = tt_hash(orig ^ 0x7F4A7C15F39CC060ull, resp);
	return h ? h : 1;
}

static inline void tt_tomb_put(tcp_conn* c){
	uint64_t x = (uint64_t)c->ip[0] << 16 | c->port[0], y = (uint64_t)c->ip[1] << 16 | c->port[1];
	tt_tomb* b = tt_tomb_bucket(x, y);
	memmove(b + 1, b, 3 * sizeof(*b)); // the oldest falls off the end
	b[0] = (tt_tomb){ tt_tomb_fp(x, y), c->first_seen };
}

// 1 and takes it if s:sp -> d:dp has a tombstone. *dir = 0 if s opened it, *first = when it first began
static inline int tt_tomb_take(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp, int* dir, uint32_t* first){
	uint64_t x = (uint64_t)s << 16 | sp, y = (uint64_t)d << 16 | dp;
	tt_tomb* b = tt_tomb_bucket(x, y);
	uint32_t f0 = tt_tomb_fp(x, y), f1 = tt_tomb_fp(y, x);
	for (int k = 0; k < 4; k++){
		if (b[k].fp && (b[k].fp == f0 || b[k].fp == f1)){
			*dir = b[k].fp != f0;
			*first = b[k].first_seen;
			b[k].fp = 0; // it's back in the table
			return 1;
		}
	}
	return 0;
}

static inline uint32_t tt_find(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp, int* dir){
	for (uint32_t i = tt_bucket[tt_bucket_of(s, sp, d, dp)]; i; i = tt_tbl[i].hash_next){
		tcp_conn* c = &tt_tbl[i];
		if (c->ip[0] == s && c->port[0] == sp && c->ip[1] == d && c->port[1] == dp){ *dir = 0; return i; }
		if (c->ip[0] == d && c->port[0] == dp && c->ip[1] == s && c->port[1] == sp){ *dir = 1; return i; }
	}
	return 0;
}

static inline void tt_unlink(uint32_t i){
	tcp_conn* c = &tt_tbl[i];
	if (c->lru_prev){ tt_tbl[c->lru_prev].lru_next = c->lru_next; } else { tt_head[c->state] = c->lru_next; }
	if (c->lru_next){ tt_tbl[c->lru_next].lru_prev = c->lru_prev; } else { tt_tail[c->state] = c->lru_prev; }
	tt_count[c->state]--;
}

static inline void tt_link(uint32_t i, int state){ // at the tail, so the head is always the oldest
	tcp_conn* c = &tt_tbl[i];
	c->state = state;
	c->lru_next = 0;
	c->lru_prev = tt_tail[state];
	if (tt_tail[state]){ tt_tbl[tt_tail[state]].lru_next = i; } else { tt_head[state] = i; }
	tt_tail[state] = i;
	tt_count[state]++;
}

static inline void tt_set_state(uint32_t i, int state, int outcome){
	tt_unlink(i);
	tt_link(i, state);
	tt_tbl[i].outcome = outcome;
}

static inline void tt_send(tt_batch* b){
	if (!b->len){ return; }
	memcpy(b->buf + b->len, "]}", 2);
	if (web_socket_send_or_reconnect(tt_ws, (unsigned char*)b->buf, b->len + 2) == 0){ TT_STAT(messages_sent, 1); }
	else { // the socket reconnects by itself, but nothing resends the batch yet (Phase 2): count what this batch held, so the loss shows up in sensor_stats
		TT_STAT(send_failures, 1);
		if (b == &tt_conns){ TT_STAT(records_lost, b->records); } else { TT_STAT(summaries_lost, b->records); }
	}
	b->len = 0;
	b->records = 0;
}

static inline void tt_add(tt_batch* b, char* rec, int n){
	if (b->len && b->len + 1 + n + 2 > TT_MSG_MAX){ tt_send(b); } // + ',' + "]}"
	if (!b->len){ b->len = sprintf(b->buf, "{\"%s\":[", b->key); b->started = tt_now; }
	else { b->buf[b->len++] = ','; }
	memcpy(b->buf + b->len, rec, n);
	b->len += n;
	b->records++;
}

static inline tt_source* tt_src(uint32_t ip){
	for (uint32_t k = tt_hash(ip, 0) & (TT_SOURCES - 1);; k = (k + 1) & (TT_SOURCES - 1)){
		tt_source* s = &tt_srcs[k];
		if (s->used && s->ip == ip){ return s; }
		if (!s->used){
			if (tt_srcs_used >= TT_SOURCES / 2){ s = &tt_srcs[TT_SOURCES]; } // half full keeps the probing short
			else { s->ip = ip; tt_srcs_used++; }
			s->used = 1;
			return s;
		}
	}
}

static inline void tt_set_bit(uint64_t* map, uint32_t h){ h &= 1023; map[h >> 6] |= 1ull << (h & 63); }

static inline int tt_bits(uint64_t* map){
	int n = 0;
	for (int k = 0; k < 16; k++){ n += __builtin_popcountll(map[k]); }
	return n;
}

static inline void tt_record(tcp_conn* c, int outcome){
	char a[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN], rec[640]; // the longest possible record is under 500 bytes
	inet_ntop(AF_INET, &c->ip[0], a, sizeof(a));
	inet_ntop(AF_INET, &c->ip[1], b, sizeof(b));
	int n = snprintf(rec, sizeof(rec),
		"{\"src\":\"%s\",\"src_port\":%u,\"dst_ip\":\"%s\",\"dst_port\":%u,\"outcome\":\"%s\",\"history\":\"%.12s\",\"midstream\":%u,"
		"\"time_started\":%u,\"time_ended\":%u,\"duration\":%u,\"total_packets\":%llu,\"source_packets\":%u,\"dest_packets\":%u,"
		"\"total_bytes\":%llu,\"source_bytes\":%llu,\"dest_bytes\":%llu,"
		"\"resumed\":%u,\"rst_spoofed\":%u,\"rst_ttl_mismatch\":%u,\"invalid_flags\":%u}",
		a, ntohs(c->port[0]), b, ntohs(c->port[1]), tt_outcome_name[outcome], c->history, c->midstream,
		c->first_seen, c->last_seen, c->last_seen - c->first_seen, // epoch seconds; on an "active" record time_ended is the last packet so far
		(unsigned long long)c->pkts[0] + c->pkts[1], c->pkts[0], c->pkts[1], // source = orig (the side that sent the SYN), dest = resp
		(unsigned long long)c->bytes[0] + c->bytes[1], (unsigned long long)c->bytes[0], (unsigned long long)c->bytes[1],
		!!(c->bits & TT_B_RESUMED), !!(c->bits & TT_B_SPOOFED), !!(c->bits & TT_B_TTL), !!(c->bits & TT_B_INVALID));
	if (outcome == TT_ACTIVE){ TT_STAT(interim, 1); } else { TT_STAT(records, 1); }
	tt_add(&tt_conns, rec, n);
}

static inline void tt_finish(uint32_t i, int outcome){ // report it, then free it
	tcp_conn* c = &tt_tbl[i];
	TT_STAT(live, -1);
	if (outcome == TT_EVICTED){ TT_STAT(evicted, 1); }
	if (outcome == TT_EVICTED_HALF_OPEN){ TT_STAT(evicted_half_open, 1); }
	if (outcome < TT_FAILURES){
		int by = outcome == TT_UNSOLICITED_SYNACK; // backscatter goes under the SYN/ACK's sender (resp), its "dst" the spoofed addresses it answered
		tt_source* s = tt_src(c->ip[by]);
		if (s == &tt_srcs[TT_SOURCES]){ TT_STAT(overflow, 1); }
		s->count[outcome]++;
		tt_set_bit(s->ports, tt_hash(c->port[!by], 1));
		tt_set_bit(s->ips, tt_hash(c->ip[!by], 2));
	}
	else { tt_record(c, outcome); }
	if (outcome == TT_IDLE_TIMEOUT || outcome == TT_HALF_CLOSED_TIMEOUT || outcome == TT_EVICTED){ tt_tomb_put(c); } // it may not be over: remember it
	tt_unlink(i);
	uint32_t* p = &tt_bucket[tt_bucket_of(c->ip[0], c->port[0], c->ip[1], c->port[1])];
	while (*p != i){ p = &tt_tbl[*p].hash_next; }
	*p = c->hash_next;
	memset(c, 0, sizeof(*c));
	c->hash_next = tt_free;
	tt_free = i;
}

static inline uint32_t tt_new(uint32_t s, uint16_t sp, uint32_t d, uint16_t dp, int state, int outcome){ // half-open, or ESTABLISHED when a tombstone brings one back
	if (state != TT_ESTABLISHED && tt_count[TT_SYN_SEEN] + tt_count[TT_SYNACK_SEEN] + tt_count[TT_PROBE] >= TT_HALF_OPEN_CAP){
		uint32_t oldest = 0; // the three share one timeout, so the oldest head is the next to expire anyway
		for (int st = TT_SYN_SEEN; st <= TT_PROBE; st++){
			uint32_t h = tt_head[st];
			if (h && (!oldest || (int32_t)(tt_tbl[h].last_seen - tt_tbl[oldest].last_seen) < 0)){ oldest = h; }
		}
		tt_finish(oldest, TT_EVICTED_HALF_OPEN);
	}
	if (!tt_free && tt_fresh == TT_MAX_CONNS){ // table full: lose the least. Under the cap, at least 3/4 of it is past the handshake
		uint32_t h = tt_head[TT_CLOSED] ? tt_head[TT_CLOSED] : tt_head[TT_RESET_SUSPECT] ? tt_head[TT_RESET_SUSPECT]
		           : tt_head[TT_CLOSING] ? tt_head[TT_CLOSING] : tt_head[TT_ESTABLISHED];
		tt_finish(h, tt_tbl[h].state == TT_CLOSED || tt_tbl[h].state == TT_RESET_SUSPECT ? tt_tbl[h].outcome : TT_EVICTED); // CLOSED and RESET_SUSPECT are only lingering: nothing lost
	}
	uint32_t i;
	if (tt_free){ i = tt_free; tt_free = tt_tbl[i].hash_next; }
	else { i = tt_fresh++; }
	tcp_conn* c = &tt_tbl[i];
	c->ip[0] = s; c->port[0] = sp; c->ip[1] = d; c->port[1] = dp;
	c->first_seen = c->last_seen = c->last_report = tt_now;
	c->midstream = state != TT_SYN_SEEN;
	uint32_t* b = &tt_bucket[tt_bucket_of(s, sp, d, dp)];
	c->hash_next = *b;
	*b = i;
	tt_link(i, state);
	c->outcome = outcome;
	TT_STAT(live, 1);
	return i;
}

#define TT_SWAP(a) do { __typeof__((a)[0]) t_ = (a)[0]; (a)[0] = (a)[1]; (a)[1] = t_; } while (0)

static inline int tt_orient(tcp_conn* c){ // midstream: guess the side on the higher (ephemeral) port opened it. 1 if the sides swapped
	if (ntohs(c->port[0]) >= ntohs(c->port[1])){ return 0; }
	TT_SWAP(c->ip); TT_SWAP(c->port); TT_SWAP(c->flags_seen); TT_SWAP(c->pkts); TT_SWAP(c->bytes); TT_SWAP(c->ttl);
	for (int k = 0; k < (int)sizeof(c->history) && c->history[k]; k++){ c->history[k] ^= 0x20; } // swap case: orig <-> resp
	return 1;
}

static inline void tt_hist(tcp_conn* c, int dir, char letter){
	if (dir){ letter |= 0x20; } // lowercase = resp
	for (int k = 0; k < (int)sizeof(c->history); k++){
		if (c->history[k] == letter){ return; }
		if (!c->history[k]){ c->history[k] = letter; return; }
	}
}

static inline int tt_ttl_ok(tcp_conn* c, int dir, uint8_t ttl){ // could this have come from that side's stack? Nothing learned yet: nothing to hold it against
	int d = (int)c->ttl[dir] - ttl;
	return !c->ttl[dir] || (d < 0 ? -d : d) <= TT_TTL_SLACK;
}

// l4 = the TCP header, len = bytes from l4 to the end of what recvfrom got
static inline void tcp_track_packet(struct iphdr* l3, unsigned char* l4, long long len, uint32_t now){
	tt_now = now;
	TT_STAT(packets, 1);
	uint16_t frag = ntohs(l3->frag_off);
	if (frag & 0x3FFF){                   // MF or an offset: fragmented TCP, which nmap -f uses to get past IDSes
		tt_src(l3->saddr)->fragments++;
		if (frag & 0x1FFF){ return; }     // not the first fragment: no TCP header here, and its "ports" would be garbage
	}
	if (len < 20){ return; }
	uint32_t s = l3->saddr, d = l3->daddr;
	uint16_t sp, dp;
	memcpy(&sp, l4, 2);
	memcpy(&dp, l4 + 2, 2);
	uint8_t f = l4[13], ttl = l3->ttl;
	long long payload = ntohs(l3->tot_len) - l3->ihl * 4 - (l4[12] >> 4) * 4; // tot_len, not n: ethernet pads short frames
	if (payload < 0){ payload = 0; }
	int invalid = (f & TT_SYN && f & (TT_FIN | TT_RST)) || (f & TT_FIN && f & TT_RST);
	int syn_only = (f & (TT_SYN | TT_ACK)) == TT_SYN && !invalid;

	int dir = 0;
	uint32_t i = tt_find(s, sp, d, dp, &dir);
	if (i && syn_only && !dir && tt_tbl[i].state == TT_CLOSED && tt_tbl[i].outcome == TT_REJECTED){ // connect() retrying after a RST (Windows does, twice): still one attempt
		tt_set_state(i, TT_SYN_SEEN, TT_NO_REPLY);
	}
	else if (i && syn_only && (tt_tbl[i].state == TT_CLOSED || tt_tbl[i].state == TT_RESET_SUSPECT || tt_tbl[i].state == TT_PROBE)){ // port reuse: the old one is over
		tt_finish(i, tt_tbl[i].outcome);
		i = 0;
	}
	if (!i){
		dir = 0;
		uint32_t first;
		if (!(f & TT_SYN) && tt_tomb_take(s, sp, d, dp, &dir, &first)){ // one that idled out is talking again: carry on with it, don't call it a probe
			i = dir ? tt_new(d, dp, s, sp, TT_ESTABLISHED, TT_IDLE_TIMEOUT) : tt_new(s, sp, d, dp, TT_ESTABLISHED, TT_IDLE_TIMEOUT);
			tt_tbl[i].first_seen = first;
			tt_tbl[i].bits = TT_B_RESUMED;
		}
		else if (invalid){ i = tt_new(s, sp, d, dp, TT_PROBE, TT_INVALID_FLAGS); }
		else if (f & TT_RST){ return; }                                          // a RST for nothing we track opens nothing
		else if (syn_only){ i = tt_new(s, sp, d, dp, TT_SYN_SEEN, TT_NO_REPLY); }
		else if (f & TT_SYN){ i = tt_new(d, dp, s, sp, TT_SYNACK_SEEN, TT_UNSOLICITED_SYNACK); dir = 1; } // SYN/ACK: we missed the SYN, or none was sent (backscatter)
		else { i = tt_new(s, sp, d, dp, TT_PROBE, TT_STEALTH_PROBE); }          // FIN, NULL, Xmas, bare ACK, or already open when we started
	}

	tcp_conn* c = &tt_tbl[i];
	c->pkts[dir]++;
	c->bytes[dir] += payload;
	c->flags_seen[dir] |= f;
	c->last_seen = now;
	tt_unlink(i);
	tt_link(i, c->state); // to the tail: its list stays oldest-first
	if (f & TT_SYN){ tt_hist(c, dir, f & TT_ACK ? 'H' : 'S'); }
	if ((f & (TT_SYN | TT_FIN | TT_RST | TT_ACK)) == TT_ACK && !payload){ tt_hist(c, dir, 'A'); }
	if (payload){ tt_hist(c, dir, 'D'); }
	if (f & TT_FIN){ tt_hist(c, dir, 'F'); }
	if (f & TT_RST){ tt_hist(c, dir, 'R'); }
	if (invalid){
		c->bits |= TT_B_INVALID;
		if (!(f & TT_RST) || (c->state != TT_ESTABLISHED && c->state != TT_CLOSING)){ return; } // SYN+FIN, or crafted flags on anything not up: counted, doesn't move it
		// FIN+RST or SYN+RST on a live connection: its receiver takes the RST (Linux checks RST before SYN and FIN), so it's handled as one below
	}

	int ack_only = (f & (TT_SYN | TT_RST | TT_ACK)) == TT_ACK; // not a SYN/ACK, not a RST; a FIN may ride along
	switch (c->state){
	case TT_SYN_SEEN:
		if (dir && (f & (TT_SYN | TT_ACK)) == (TT_SYN | TT_ACK)){ tt_set_state(i, TT_SYNACK_SEEN, TT_HALF_OPEN_ABANDONED); }
		else if (!dir && ack_only){ tt_set_state(i, TT_ESTABLISHED, TT_IDLE_TIMEOUT); } // the mirror lost the SYN/ACK, or we only see one side
		break;
	case TT_SYNACK_SEEN:
		if (!dir && ack_only){ tt_set_state(i, TT_ESTABLISHED, TT_IDLE_TIMEOUT); }
		break;
	case TT_PROBE: // real traffic: data, or ACKs from both sides. A stealth probe gets a RST or nothing back
		if (ack_only && (payload || c->flags_seen[!dir] & TT_ACK)){
			if (tt_orient(c)){ dir = !dir; }
			tt_set_state(i, TT_ESTABLISHED, TT_IDLE_TIMEOUT);
		}
		break;
	}

	// Closed by a RST and still lingering: was the RST real? A host that really reset has no socket left, so all it
	// can send is more RSTs (for the other side's data still in flight). Anything else from it means the RST was forged.
	if (c->bits & TT_B_RESET){
		int x = c->bits & TT_B_RST_DIR;
		if (dir == x && !(f & TT_RST) && tt_ttl_ok(c, dir, ttl)){ // its sender is still talking: put the connection back
			c->bits = (c->bits & ~TT_B_RESET) | TT_B_SPOOFED | TT_B_PENDING;
			if (c->flags_seen[0] & c->flags_seen[1] & TT_FIN && !(f & TT_FIN)){ tt_set_state(i, TT_CLOSED, TT_CLOSED_FIN); return; } // both FINs went by while it was held
			if ((c->flags_seen[0] | c->flags_seen[1]) & TT_FIN){ tt_set_state(i, TT_CLOSING, TT_HALF_CLOSED_TIMEOUT); }
			else { tt_set_state(i, TT_ESTABLISHED, TT_IDLE_TIMEOUT); }
			// and on: this packet may be a FIN
		}
		else if (dir != x && f & TT_RST && tt_ttl_ok(c, dir, ttl)){ // the other side resets too (no host answers a RST with one): both aborted
			c->bits &= ~TT_B_RESET;
			tt_set_state(i, TT_CLOSED, TT_RESET_BY_BOTH);
			return;
		}
		else { return; } // its sender's RSTs for data in flight, the other side's data in flight, more forged RSTs: nothing changes
	}
	// A forged RST was just proven. Its target's first word since: a RST means it believed it and dropped the connection
	if (c->bits & TT_B_PENDING && dir != (c->bits & TT_B_RST_DIR)){
		c->bits &= ~TT_B_PENDING;
		if (f & TT_RST && tt_ttl_ok(c, dir, ttl)){ tt_set_state(i, TT_CLOSED, TT_RESET_INJECTED); return; }
	}
	if (!(f & TT_RST)){ c->ttl[dir] = ttl; } // its latest, so a route change moves it for good. Never from a RST: that's what gets checked

	if (f & TT_RST){ // ends it from any state; the state and who sent it decide how
		int o;
		switch (c->state){
		case TT_SYN_SEEN:    o = dir ? TT_REJECTED : TT_HALF_OPEN_RESET; break;
		case TT_SYNACK_SEEN: o = dir ? TT_RESET_BY_RESP : c->midstream ? TT_UNSOLICITED_SYNACK : TT_HALF_OPEN_RESET; break; // midstream: no SYN went by, it's backscatter
		case TT_PROBE:       o = c->outcome; break; // the probed port is closed
		case TT_ESTABLISHED:
		case TT_CLOSING:
			o = c->state == TT_CLOSING ? TT_FIN_THEN_RESET : dir ? TT_RESET_BY_RESP
			  : c->bytes[0] + c->bytes[1] || c->midstream ? TT_RESET_BY_ORIG : TT_CONNECT_THEN_RESET; // midstream: any payload may have been before we saw it
			c->bits = (c->bits & ~(TT_B_RST_DIR | TT_B_PENDING)) | TT_B_RESET | dir; // held, in case its sender talks again
			if (!tt_ttl_ok(c, dir, ttl)){ c->bits |= TT_B_TTL; tt_set_state(i, TT_RESET_SUSPECT, o); return; } // likely forged: held longer
			break;
		case TT_CLOSED: // both FINs, then a RST: one side had already given up (FIN_WAIT_2 timeout, a RST in TIME_WAIT). Not sent until the linger ends, so it can still change
			if (c->outcome == TT_CLOSED_FIN){ c->outcome = TT_FIN_THEN_RESET; }
			if (!tt_ttl_ok(c, dir, ttl)){ c->bits |= TT_B_TTL; }
			return;
		default:             return;
		}
		tt_set_state(i, TT_CLOSED, o);
		return;
	}
	if (f & TT_FIN && (c->state == TT_ESTABLISHED || c->state == TT_CLOSING)){ // the ACK bit doesn't matter: FIN and FIN/ACK are one case
		if (c->flags_seen[0] & c->flags_seen[1] & TT_FIN){ tt_set_state(i, TT_CLOSED, TT_CLOSED_FIN); return; }
		if (c->state == TT_ESTABLISHED){ tt_set_state(i, TT_CLOSING, TT_HALF_CLOSED_TIMEOUT); } // one FIN is a half-close: the other side can keep sending
	}
	if ((c->state == TT_ESTABLISHED || c->state == TT_CLOSING) && TT_AGE(c->last_report) >= TT_INTERIM_SECONDS){ // SSH, C2: show up before they end
		tt_record(c, TT_ACTIVE);
		c->last_report = now;
	}
}

// icmp = the ICMP header, len = bytes from icmp to the end of what recvfrom got
static inline void tcp_track_icmp(unsigned char* icmp, long long len, uint32_t now){
	tt_now = now;
	TT_STAT(icmp, 1);
	if (len < 8 + 20 || icmp[0] != 3){ return; } // 3 = destination unreachable
	unsigned char* ip = icmp + 8;               // it quotes the packet that failed: its IP header, then 8 bytes of TCP (both ports)
	int ihl = (ip[0] & 0x0F) * 4;
	if (ihl < 20 || len < 8 + ihl + 4 || ip[9] != IPPROTO_TCP){ return; }
	uint32_t s, d;
	uint16_t sp, dp;
	memcpy(&s, ip + 12, 4);
	memcpy(&d, ip + 16, 4);
	memcpy(&sp, ip + ihl, 2);
	memcpy(&dp, ip + ihl + 2, 2);
	int dir;
	uint32_t i = tt_find(s, sp, d, dp, &dir);
	if (i && dir == 0 && tt_tbl[i].state == TT_SYN_SEEN){ tt_set_state(i, TT_CLOSED, TT_UNREACHABLE); }
}

static inline void tt_summaries(void){
	for (int k = 0; k <= TT_SOURCES; k++){
		tt_source* s = &tt_srcs[k];
		if (!s->used){ continue; }
		char ip[INET_ADDRSTRLEN] = "overflow", rec[1024];
		if (k < TT_SOURCES){ inet_ntop(AF_INET, &s->ip, ip, sizeof(ip)); }
		int n = snprintf(rec, sizeof(rec), "{\"src\":\"%s\",\"window_start\":%u", ip, tt_window);
		for (int o = 0; o < TT_FAILURES; o++){ n += snprintf(rec + n, sizeof(rec) - n, ",\"%s\":%u", tt_outcome_name[o], s->count[o]); }
		n += snprintf(rec + n, sizeof(rec) - n, ",\"fragments\":%u,\"distinct_dst_ports\":%d,\"distinct_dst_ips\":%d}", s->fragments, tt_bits(s->ports), tt_bits(s->ips));
		tt_add(&tt_scans, rec, n);
	}
	tt_send(&tt_scans);
	memset(tt_srcs, 0, sizeof(tt_srcs));
	tt_srcs_used = 0;
}

static inline void tcp_track_tick(uint32_t now){
	tt_now = now;
	for (int st = TT_SYN_SEEN; st < TT_STATES; st++){ // each head is its list's oldest: when nothing has expired, that's one check
		while (tt_head[st] && TT_AGE(tt_tbl[tt_head[st]].last_seen) >= tt_timeout[st]){ tt_finish(tt_head[st], tt_tbl[tt_head[st]].outcome); }
	}
	if (tt_conns.len && TT_AGE(tt_conns.started) >= TT_BATCH_SECONDS){ tt_send(&tt_conns); }
	if (!tt_window){ tt_window = now; }
	if (TT_AGE(tt_window) >= TT_SUMMARY_SECONDS){
		tt_summaries();
		tt_window = now;
	}
}

static inline int tcp_track_init(web_socket* ws){
	tt_ws = ws;
	return getrandom(tt_seed, sizeof(tt_seed), 0) == sizeof(tt_seed) ? 0 : -1;
}

// TCP_TRACK_WORKER's handler. data = the IPv4 header onward, len = bytes in data (the capture loop already checked ihl >= 5)
static inline void tcp_track_worker_packet(unsigned char* data, long long len){
	struct iphdr* l3 = (struct iphdr*)data;
	long long l3_len = l3->ihl * 4;
	if (len < l3_len){ return; } // a tot_len shorter than the header cut the copy short
	if (l3->protocol == IPPROTO_TCP){ tcp_track_packet(l3, data + l3_len, len - l3_len, time(NULL)); }
	else { tcp_track_icmp(data + l3_len, len - l3_len, time(NULL)); }
}

static inline void tcp_track_worker_tick(void){ tcp_track_tick(time(NULL)); }

#endif // TCP_TRACK_C
