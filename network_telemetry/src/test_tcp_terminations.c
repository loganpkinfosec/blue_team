// test_tcp_terminations.c - replay a pcap through tcp_track.c the way network_telemtry_injestor.c feeds it,
// on the pcap's clock instead of time(NULL). Prints every message tcp_track.c would send, one per line.   (written by Claude)
//
//   gcc -O0 -g -std=gnu11 -Wall -Wextra -fsanitize=address,undefined -o test_tcp_terminations src/test_tcp_terminations.c
//   ./test_tcp_terminations file.pcap
//   python3 -I src/test_tcp_terminations.py   # builds it, replays every Leviathan tcp_terminations scenario, prints a table
//
// Same path as the real sensor: ETH_P_IP only, ihl check, end at the IP total length (set_current_packet),
// a malloc'd copy from the IP header on (post_packet), tcp_track_worker_packet(), then a tick after each
// packet and once a second while the capture is quiet (worker_thread). Needs a little-endian, microsecond,
// Ethernet pcap. No root, no network.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <linux/ip.h>
#include <linux/if_ether.h>
#include <time.h>

static uint32_t replay_now;
#define time(x) replay_now // tcp_track_worker_packet()/tcp_track_worker_tick() read the pcap's clock

#define TT_MAX_CONNS (1u << 12)
typedef struct web_socket { int unused; } web_socket;
static int web_socket_send_or_reconnect(web_socket* ws, unsigned char* json, size_t len){
	(void)ws;
	fwrite(json, 1, len, stdout);
	fputc('\n', stdout);
	return 0;
}
#include "tcp_track.c"

int main(int argc, char** argv){
	if (argc < 2){ fprintf(stderr, "usage: %s file.pcap\n", argv[0]); return 2; }
	FILE* f = fopen(argv[1], "rb");
	if (!f){ perror("fopen"); return 2; }
	unsigned char gh[24];
	if (fread(gh, 1, 24, f) != 24 || *(uint32_t*)gh != 0xa1b2c3d4u || *(uint32_t*)(gh + 20) != 1){ fprintf(stderr, "need a little-endian, microsecond, Ethernet pcap\n"); return 2; }

	web_socket ws;
	tcp_track_init(&ws);
	static unsigned char frame_buf[65536 + 2] __attribute__((aligned(16)));
	unsigned char* frame = frame_buf + 2; // the IP header lands 4-byte aligned
	uint32_t last = 0, ticked = 0;
	int started = 0;
	unsigned char ph[16];
	while (fread(ph, 1, 16, f) == 16){
		uint32_t sec = *(uint32_t*)ph, incl = *(uint32_t*)(ph + 8);
		if (incl > 65536 || fread(frame, 1, incl, f) != incl){ break; }
		if (!started){ started = 1; replay_now = sec; tcp_track_tick(sec); ticked = sec; }
		while (ticked + 1 <= sec){ ticked++; replay_now = ticked; tcp_track_worker_tick(); } // a quiet second: the worker ticks
		last = replay_now = sec;

		// handle_packets(): an 8 KiB recv buffer, IPv4 only, a sane ihl, TCP and ICMP to the tracker
		long long n = incl > 8192 ? 8192 : incl;
		if (n < (long long)(sizeof(struct ethhdr) + sizeof(struct iphdr))){ continue; }
		if (((frame[12] << 8) | frame[13]) != ETH_P_IP){ continue; }
		struct iphdr* l3 = (struct iphdr*)(frame + 14);
		long long l3_len = l3->ihl * 4;
		if (l3_len < 20 || 14 + l3_len > n){ continue; }
		if (l3->protocol != IPPROTO_TCP && l3->protocol != IPPROTO_ICMP){ continue; }
		long long end = n; // set_current_packet(): stop at the IP total length, not the ethernet padding
		long long ip_end = 14 + ((frame[16] << 8) | frame[17]);
		if (ip_end < n){ end = ip_end; }
		unsigned char* data = frame + 14;
		if (data >= frame + end){ continue; } // post_packet()'s bounds check
		long long len = (frame + end) - data;
		unsigned char* copy = malloc(len);   // post_packet()'s copy
		if (!copy){ return 2; }
		memcpy(copy, data, len);
		tcp_track_worker_packet(copy, len);
		free(copy);
		tcp_track_worker_tick();             // worker_thread() ticks after every packet
	}
	for (uint32_t t = last + 1; t <= last + 400; t++){ replay_now = t; tcp_track_worker_tick(); } // past the longest timeout (300 s) and a summary window
	tt_send(&tt_conns);
	return 0;
}
