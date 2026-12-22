// test_tcp_track.c - make test-tcp: fake packets through tcp_track.c on a fake clock, one case per outcome   (written by Claude)
// Exit 0 only if every case reports what it should. No root, no network.
#define _GNU_SOURCE // memmem
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <linux/ip.h>

#define TT_MAX_CONNS 64 // half-open cap 16, so the eviction case is quick
typedef struct web_socket { int unused; } web_socket;
static char sent[1 << 20]; // every message tcp_track.c sent, one per line
static size_t sent_len;
static int web_socket_send_or_reconnect(web_socket* ws, unsigned char* json, size_t len){
	(void)ws;
	if (sent_len + len + 2 > sizeof(sent)){ exit(2); }
	memcpy(sent + sent_len, json, len);
	sent_len += len;
	sent[sent_len++] = '\n';
	return 0;
}
#include "tcp_track.c"

#define F TT_FIN
#define S TT_SYN
#define R TT_RST
#define A TT_ACK
static uint32_t now = 1000;
static const char* server = "10.9.9.9";
static int ttl; // what pkt() puts in the IP header. 0 = the tracker has nothing to check RSTs against

static void pkt(const char* src, int sport, const char* dst, int dport, int flags, int payload, int frag_off){
	union { struct iphdr ip; unsigned char b[40]; } p = {0};
	p.ip.ihl = 5;
	p.ip.ttl = ttl;
	p.ip.tot_len = htons(40 + payload);
	p.ip.frag_off = htons(frag_off);
	p.ip.saddr = inet_addr(src);
	p.ip.daddr = inet_addr(dst);
	unsigned char* t = p.b + 20;
	t[0] = sport >> 8; t[1] = sport; t[2] = dport >> 8; t[3] = dport;
	t[12] = 5 << 4;
	t[13] = flags;
	tcp_track_packet(&p.ip, t, 20, now);
}
#define OUT(client, flags, payload) pkt(client, 40000, server, 80, flags, payload, 0) // client -> server:80
#define IN(client, flags, payload)  pkt(server, 80, client, 40000, flags, payload, 0) // and back

static void handshake(const char* client){ OUT(client, S, 0); IN(client, S | A, 0); OUT(client, A, 0); }

static void unreachable(const char* client){ // a firewall REJECT's answer to client's SYN to server:80
	unsigned char m[8 + 20 + 8] = { 3, 3 }; // destination unreachable, port unreachable
	unsigned char* ip = m + 8;
	ip[0] = 0x45;
	ip[9] = IPPROTO_TCP;
	uint32_t s = inet_addr(client), d = inet_addr(server);
	memcpy(ip + 12, &s, 4);
	memcpy(ip + 16, &d, 4);
	ip[20] = 40000 >> 8; ip[21] = 40000 & 0xFF; ip[22] = 0; ip[23] = 80;
	tcp_track_icmp(m, sizeof(m), now);
}

// 1 if the skip'th record (0 = first) with this src is missing or lacks want
static int expect(int skip, const char* src, const char* want){
	char key[64];
	snprintf(key, sizeof(key), "{\"src\":\"%s\"", src);
	char* r = sent;
	for (int k = 0; (r = strstr(r, key)) && k < skip; k++){ r++; }
	if (!r){ printf("FAIL %s: no record #%d\n", src, skip); return 1; }
	char* end = strchr(r, '}');
	if (!memmem(r, end - r + 1, want, strlen(want))){ printf("FAIL %s: want %s in %.*s\n", src, want, (int)(end - r + 1), r); return 1; }
	return 0;
}

// how many records and summaries have this src
static int count(const char* src){
	char key[64];
	snprintf(key, sizeof(key), "{\"src\":\"%s\"", src);
	int n = 0;
	for (char* r = sent; (r = strstr(r, key)); r++){ n++; }
	return n;
}

// 1 if any record or summary with this src has unwanted in it
static int absent(const char* src, const char* unwanted){
	char key[64];
	snprintf(key, sizeof(key), "{\"src\":\"%s\"", src);
	for (char* r = sent; (r = strstr(r, key)); r++){
		char* end = strchr(r, '}');
		if (memmem(r, end - r + 1, unwanted, strlen(unwanted))){ printf("FAIL %s: don't want %s in %.*s\n", src, unwanted, (int)(end - r + 1), r); return 1; }
	}
	return 0;
}

int main(void){
	web_socket ws;
	tcp_track_init(&ws);
	tcp_track_tick(now); // starts the summary window

	OUT("10.0.0.1", S, 0);
	OUT("10.0.0.2", S, 0); IN("10.0.0.2", R | A, 0);
	OUT("10.0.0.3", S, 0); unreachable("10.0.0.3");
	OUT("10.0.0.4", S, 0); IN("10.0.0.4", S | A, 0); OUT("10.0.0.4", R, 0);
	OUT("10.0.0.5", S, 0); IN("10.0.0.5", S | A, 0); IN("10.0.0.5", S | A, 0);
	handshake("10.0.0.6"); OUT("10.0.0.6", R | A, 0);
	handshake("10.0.0.7"); OUT("10.0.0.7", A, 100); IN("10.0.0.7", A, 200); OUT("10.0.0.7", F | A, 0); IN("10.0.0.7", F | A, 0); OUT("10.0.0.7", A, 0);
	handshake("10.0.0.8"); OUT("10.0.0.8", A, 10); OUT("10.0.0.8", F | A, 0); IN("10.0.0.8", R, 0);
	handshake("10.0.0.9"); OUT("10.0.0.9", A, 10); OUT("10.0.0.9", R | A, 0);
	handshake("10.0.0.10"); OUT("10.0.0.10", A, 10); IN("10.0.0.10", R | A, 0);
	handshake("10.0.0.11"); OUT("10.0.0.11", F | A, 0);
	handshake("10.0.0.12"); OUT("10.0.0.12", A, 10);
	pkt("10.0.0.13", 40000, server, 81, F, 0, 0); pkt(server, 81, "10.0.0.13", 40000, R | A, 0, 0); // -sF, closed port answers RST
	pkt("10.0.0.13", 40001, server, 82, F | 0x08 | 0x20, 0, 0);                                      // -sX (FIN PSH URG), silence
	OUT("10.0.0.14", S | F, 0);
	pkt("10.0.0.15", 443, "10.8.8.8", 50000, A, 100, 0); pkt("10.8.8.8", 50000, "10.0.0.15", 443, A, 0, 0); // already open when we started
	handshake("10.0.0.18"); OUT("10.0.0.18", F | A, 0); IN("10.0.0.18", F | A, 0);  // closed and lingering, then
	handshake("10.0.0.18"); OUT("10.0.0.18", A, 10); OUT("10.0.0.18", R | A, 0);    // the same tuple again
	pkt("10.0.0.19", 40000, server, 80, 0, 0, 185);                                 // a fragment at offset 185 * 8
	handshake("10.0.0.17"); OUT("10.0.0.17", A, 10); now += 61; OUT("10.0.0.17", A, 10); // still busy a minute in

	// forged RSTs. TTL 64 is the real hosts; anything far off is someone else
	ttl = 64; handshake("10.0.0.20"); OUT("10.0.0.20", A, 10);
	ttl = 250; IN("10.0.0.20", R | A, 0);                       // injected "from the server"
	ttl = 64;  IN("10.0.0.20", A, 100); OUT("10.0.0.20", R, 0); // the real server keeps sending; the client believed it and RSTs that
	ttl = 64; handshake("10.0.0.21"); OUT("10.0.0.21", A, 10);
	ttl = 200; IN("10.0.0.21", R, 0);                           // forged, and ignored by both ends
	ttl = 64;  OUT("10.0.0.21", A, 0); IN("10.0.0.21", A, 100); OUT("10.0.0.21", A, 0); OUT("10.0.0.21", F | A, 0); IN("10.0.0.21", F | A, 0); OUT("10.0.0.21", A, 0);
	ttl = 0; handshake("10.0.0.22"); OUT("10.0.0.22", A, 10); IN("10.0.0.22", R, 0); // no TTLs: only its "sender" talking afterwards gives it away
	IN("10.0.0.22", A, 100); OUT("10.0.0.22", A, 0); OUT("10.0.0.22", F | A, 0); IN("10.0.0.22", F | A, 0);
	handshake("10.0.0.23"); OUT("10.0.0.23", A, 10); OUT("10.0.0.23", R | A, 0); IN("10.0.0.23", R | A, 0); // both abort
	handshake("10.0.0.24"); OUT("10.0.0.24", A, 10); OUT("10.0.0.24", F | R | A, 0);                      // crafted FIN+RST still resets it
	handshake("10.0.0.25"); OUT("10.0.0.25", A, 10); OUT("10.0.0.25", F | A, 0); IN("10.0.0.25", A, 0); IN("10.0.0.25", F | A, 0); OUT("10.0.0.25", R, 0); // both FINs, then a RST
	IN("10.0.0.26", S | A, 0); OUT("10.0.0.26", R, 0);         // a SYN/ACK nobody asked for: backscatter, blamed on its sender
	for (int k = 0; k < 3; k++){ OUT("10.0.0.27", S, 0); IN("10.0.0.27", R | A, 0); } // Windows connect() to a closed port: one attempt, three SYNs
	OUT("10.0.0.28", S, 0); now += 32; tcp_track_tick(now); OUT("10.0.0.28", S, 0); // Linux's last SYN retry, 32 s on: the same attempt
	handshake("10.0.0.29"); uint32_t t29 = now; OUT("10.0.0.29", A, 10);
	now += 301; tcp_track_tick(now);                            // idles out
	OUT("10.0.0.29", A, 0); now += 50; OUT("10.0.0.29", A, 0); OUT("10.0.0.29", R | A, 0); // keep-alives, then the RST that ends it

	now += 400; tcp_track_tick(now); // everything above has ended; summaries and the connections batch go

	for (int port = 1; port <= TT_HALF_OPEN_CAP + 4; port++){ pkt("10.0.0.16", 40000, server, port, S, 0, 0); } // 4 past the cap
	now += 100; tcp_track_tick(now);

	int fails = 0;
	fails += expect(0, "10.0.0.1", "\"no_reply\":1,");
	fails += expect(0, "10.0.0.2", "\"rejected\":1,");
	fails += expect(0, "10.0.0.3", "\"unreachable\":1,");
	fails += expect(0, "10.0.0.4", "\"half_open_reset\":1,");
	fails += expect(0, "10.0.0.5", "\"half_open_abandoned\":1,");
	fails += expect(0, "10.0.0.6", "\"connect_then_reset\":1,");
	fails += expect(0, "10.0.0.7", "\"outcome\":\"closed_fin\",\"history\":\"ShADdFf\",\"midstream\":0");
	fails += expect(0, "10.0.0.7", "\"total_packets\":8,\"source_packets\":5,\"dest_packets\":3,\"total_bytes\":300,\"source_bytes\":100,\"dest_bytes\":200");
	fails += expect(1, "10.0.0.17", "\"time_started\":1000,\"time_ended\":1061,\"duration\":61,");
	fails += expect(0, "10.0.0.8", "\"outcome\":\"fin_then_reset\"");
	fails += expect(0, "10.0.0.9", "\"outcome\":\"reset_by_orig\"");
	fails += expect(0, "10.0.0.10", "\"outcome\":\"reset_by_resp\"");
	fails += expect(0, "10.0.0.11", "\"outcome\":\"half_closed_timeout\"");
	fails += expect(0, "10.0.0.12", "\"outcome\":\"idle_timeout\"");
	fails += expect(0, "10.0.0.13", "\"stealth_probe\":2,");
	fails += expect(0, "10.0.0.13", "\"distinct_dst_ips\":1}");
	fails += expect(0, "10.0.0.14", "\"invalid_flags\":1,");
	fails += expect(0, "10.8.8.8", "\"src_port\":50000,\"dst_ip\":\"10.0.0.15\",\"dst_port\":443,\"outcome\":\"idle_timeout\",\"history\":\"dA\",\"midstream\":1");
	fails += expect(0, "10.0.0.16", "\"no_reply\":16,");
	fails += expect(0, "10.0.0.16", "\"evicted\":4,");
	fails += expect(0, "10.0.0.17", "\"outcome\":\"active\"");
	fails += expect(1, "10.0.0.17", "\"outcome\":\"idle_timeout\"");
	fails += expect(0, "10.0.0.18", "\"outcome\":\"closed_fin\"");
	fails += expect(1, "10.0.0.18", "\"outcome\":\"reset_by_orig\"");
	fails += expect(0, "10.0.0.19", "\"fragments\":1,");
	fails += expect(0, "10.0.0.20", "\"outcome\":\"reset_injected\"");
	fails += expect(0, "10.0.0.20", "\"rst_spoofed\":1,\"rst_ttl_mismatch\":1,");
	fails += expect(0, "10.0.0.21", "\"outcome\":\"closed_fin\"");
	fails += expect(0, "10.0.0.21", "\"rst_spoofed\":1,\"rst_ttl_mismatch\":1,");
	fails += expect(0, "10.0.0.22", "\"outcome\":\"closed_fin\"");
	fails += expect(0, "10.0.0.22", "\"rst_spoofed\":1,\"rst_ttl_mismatch\":0,");
	fails += expect(0, "10.0.0.23", "\"outcome\":\"reset_by_both\"");
	fails += expect(0, "10.0.0.24", "\"outcome\":\"reset_by_orig\"");
	fails += expect(0, "10.0.0.24", "\"invalid_flags\":1}");
	fails += expect(0, "10.0.0.25", "\"outcome\":\"fin_then_reset\"");
	fails += expect(0, server, "\"unsolicited_synack\":1,");
	fails += absent("10.0.0.26", "\"half_open_reset\":1");
	fails += expect(0, "10.0.0.27", "\"rejected\":1,");
	fails += expect(0, "10.0.0.28", "\"no_reply\":1,");
	if (count("10.0.0.28") != 1){ printf("FAIL 10.0.0.28: one attempt, %d summaries\n", count("10.0.0.28")); fails++; }
	fails += expect(0, "10.0.0.29", "\"outcome\":\"idle_timeout\"");
	char resumed[160];
	snprintf(resumed, sizeof(resumed), "\"outcome\":\"reset_by_orig\",\"history\":\"AR\",\"midstream\":1,\"time_started\":%u,", t29);
	fails += expect(1, "10.0.0.29", resumed);
	fails += expect(1, "10.0.0.29", "\"resumed\":1,");
	fails += absent("10.0.0.29", "\"stealth_probe\":1");
	if (fails){ printf("sent:\n%s", sent); return 1; }
	printf("tcp_track: every case passed\n");
	return 0;
}
