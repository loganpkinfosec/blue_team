// inject.c - make test-loss: replays a pcap onto an interface at a fixed packet rate   (written by Claude)
//
//     inject <ifname> <pcap> <pps> <loops>
//
// Sends every frame of the pcap, in order, loops times, paced to pps (it spins on
// the clock, so it uses one core). Loop i adds i to the second octet of every IPv4
// address in the frame, in both directions, and fixes the IP, TCP and UDP checksums,
// so each loop's flows are new ones to the IDS (gen_traffic.py's addresses leave room
// for 127 loops). Prints one JSON line: frames sent, send errors, seconds, achieved pps.
// Needs CAP_NET_RAW: run_loss_test.py runs it inside its own user and network namespace.
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/if_packet.h>

typedef struct { uint32_t len; unsigned char* data; } frame;

static uint64_t now_ns(void){
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static void csum_add(unsigned char* p, uint32_t delta){ // a 16-bit ones'-complement checksum, after its covered words grew by delta
	uint32_t s = (~(uint32_t)(p[0] << 8 | p[1]) & 0xFFFF) + delta;
	while (s >> 16){ s = (s & 0xFFFF) + (s >> 16); }
	s = ~s & 0xFFFF;
	p[0] = s >> 8;
	p[1] = s;
}

static void rewrite(unsigned char* f, uint32_t len, int loop){
	if (len < 34 || f[12] != 0x08 || f[13] != 0x00){ return; }
	unsigned char* ip = f + 14;
	int ihl = (ip[0] & 0x0F) * 4;
	ip[13] += loop; // saddr's second octet: the low byte of a 16-bit word, so that word grows by loop
	ip[17] += loop; // daddr's
	csum_add(ip + 10, 2 * loop);
	unsigned char* l4 = ip + ihl;
	if (ip[9] == 6 && len >= 14u + ihl + 20){ csum_add(l4 + 16, 2 * loop); } // the pseudo-header holds both addresses
	if (ip[9] == 17 && len >= 14u + ihl + 8 && (l4[6] | l4[7])){ csum_add(l4 + 6, 2 * loop); }
}

int main(int argc, char** argv){
	if (argc != 5){ fprintf(stderr, "usage: %s <ifname> <pcap> <pps> <loops>\n", argv[0]); return 2; }
	double pps = atof(argv[3]);
	int loops = atoi(argv[4]);
	if (pps <= 0 || loops < 1 || loops > 127){ fprintf(stderr, "pps > 0, 1 <= loops <= 127\n"); return 2; }

	FILE* in = fopen(argv[2], "rb");
	if (!in){ perror(argv[2]); return 1; }
	unsigned char gh[24];
	if (fread(gh, 1, 24, in) != 24 || *(uint32_t*)gh != 0xA1B2C3D4){ fprintf(stderr, "not a little-endian pcap\n"); return 1; }
	size_t n = 0, cap = 1 << 16;
	frame* frames = malloc(cap * sizeof(frame));
	uint32_t rh[4];
	while (fread(rh, 4, 4, in) == 4){
		if (n == cap){ cap *= 2; frames = realloc(frames, cap * sizeof(frame)); }
		frames[n].len = rh[2];
		frames[n].data = malloc(rh[2]);
		if (fread(frames[n].data, 1, rh[2], in) != rh[2]){ break; }
		n++;
	}
	fclose(in);

	int fd = socket(AF_PACKET, SOCK_RAW, 0); // protocol 0: send only, never receives
	if (fd < 0){ perror("socket"); return 1; }
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_ifindex = if_nametoindex(argv[1]) };
	if (!sll.sll_ifindex || bind(fd, (struct sockaddr*)&sll, sizeof(sll)) != 0){ perror(argv[1]); return 1; }

	unsigned char buf[65536];
	unsigned long long sent = 0, errors = 0, retries = 0, k = 0;
	uint64_t t0 = now_ns();
	for (int loop = 0; loop < loops; loop++){
		for (size_t i = 0; i < n; i++, k++){
			uint64_t due = t0 + (uint64_t)(k * 1e9 / pps);
			while (now_ns() < due){}
			memcpy(buf, frames[i].data, frames[i].len);
			if (loop){ rewrite(buf, frames[i].len, loop); }
			for (;;){
				if (send(fd, buf, frames[i].len, 0) == (ssize_t)frames[i].len){ sent++; break; }
				if (errno == ENOBUFS || errno == EAGAIN){ retries++; continue; }
				errors++;
				break;
			}
		}
	}
	double secs = (now_ns() - t0) / 1e9;
	printf("{\"frames\":%llu,\"errors\":%llu,\"retries\":%llu,\"seconds\":%.3f,\"pps\":%.0f}\n", sent, errors, retries, secs, sent / secs);
	return errors ? 1 : 0;
}
