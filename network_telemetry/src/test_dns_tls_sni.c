// test_dns_tls_sni.c - make test-sni: ClientHellos made by OpenSSL's own TLS and QUIC clients through dns_tls_sni.c   (written by Claude)
// Then the same packets cut short and corrupted, each in a buffer of its exact size so ASan sees any read past it.
// Exit 0 only if every case reports what it should. No root, no network. Needs OpenSSL 3.5+ (its QUIC client, and X25519MLKEM768).
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/quic.h>

#define TLS_SNI_CLIENT_HELLO_HANDSHAKE 0x16
typedef struct web_socket { int unused; } web_socket;
static char sent[4096]; // the last message dns_tls_sni.c sent
static int messages;
static int web_socket_send_or_reconnect(web_socket* ws, unsigned char* json, size_t len){
	(void)ws;
	if (len >= sizeof(sent)){ exit(2); }
	memcpy(sent, json, len);
	sent[len] = 0;
	messages++;
	return 0;
}
// the injestor's builders, cut down: the same output for the names used here
static int json_builder(unsigned char* parent, unsigned char* kv[], size_t n, unsigned char* out, int off){
	(void)off;
	int o = sprintf((char*)out, "{\"%s\":[{", parent);
	for (size_t i = 0; i < n; i += 2){ o += sprintf((char*)out + o, "%s\"%s\":\"%s\"", i ? "," : "", kv[i], kv[i + 1]); }
	return o + sprintf((char*)out + o, "}");
}
static int json_terminate(unsigned char* out, int off){ return off + sprintf((char*)out + off, "]}"); }

#include "../../ids/src/parse_tls_sni.c"
#include "dns_tls_sni.c"

static int failed;
static void check(bool ok, const char* what){
	printf("%s  %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok){ failed = 1; }
}

// 10.0.0.5:40000 -> 9.9.9.9:853 through the worker's handler, in a buffer of exactly its size
static void packet(int protocol, const unsigned char* l7, int len){
	int l4_len = protocol == IPPROTO_TCP ? 20 : 8, total = 20 + l4_len + len;
	unsigned char* ip = calloc(1, total);
	ip[0] = 0x45;
	ip[9] = protocol;
	memcpy(ip + 12, "\x0a\x00\x00\x05\x09\x09\x09\x09", 8);
	memcpy(ip + 20, "\x9c\x40\x03\x55", 4);
	if (protocol == IPPROTO_TCP){ ip[20 + 12] = 5 << 4; }
	memcpy(ip + 20 + l4_len, l7, len);
	dns_tls_worker_packet(ip, total);
	free(ip);
}

static bool reported(const char* name, const char* transport){
	char want[512];
	snprintf(want, sizeof(want), "{\"sni\":[{\"sni\":\"%s\",\"src\":\"10.0.0.5\",\"dst_ip\":\"9.9.9.9\",\"dst_port\":\"853\",\"src_port\":\"40000\",\"transport_protocol\":\"%s\"}]}", name, transport);
	bool ok = messages == 1 && strcmp(sent, want) == 0;
	if (!ok){ printf("      %d messages, last: %s\n", messages, sent); }
	messages = 0;
	sent[0] = 0;
	return ok;
}

// the first flight of an OpenSSL client. name NULL = no SNI. groups: X25519 fits one packet, X25519MLKEM768 doesn't
static int client_hello(bool quic, const char* name, const char* groups, unsigned char* out, int cap){
	SSL_CTX* ctx = SSL_CTX_new(quic ? OSSL_QUIC_client_method() : TLS_client_method());
	SSL* ssl = SSL_new(ctx);
	BIO *mine, *net;
	if (!SSL_set1_groups_list(ssl, groups)){ ERR_print_errors_fp(stdout); exit(2); } // X25519MLKEM768 needs OpenSSL 3.5
	if (name){ SSL_set_tlsext_host_name(ssl, name); }
	SSL_set_alpn_protos(ssl, (unsigned char*)"\x03" "doq", 4);
	if (quic){
		BIO_new_bio_dgram_pair(&mine, 0, &net, 0);
		BIO_dgram_set_caps(net, BIO_DGRAM_CAP_HANDLES_DST_ADDR); // or the client can't send to the address below
		BIO_ADDR* peer = BIO_ADDR_new();
		struct in_addr a = { .s_addr = htonl(0x7F000001) };
		BIO_ADDR_rawmake(peer, AF_INET, &a, sizeof(a), htons(853));
		SSL_set1_initial_peer_addr(ssl, peer);
		SSL_set_blocking_mode(ssl, 0);
		BIO_ADDR_free(peer);
	}
	else { BIO_new_bio_pair(&mine, 0, &net, 0); }
	SSL_set_bio(ssl, mine, mine);
	int err = SSL_get_error(ssl, SSL_connect(ssl)); // no answer comes: it stops after its first flight
	int n = BIO_read(net, out, cap); // QUIC: one datagram
	if (n <= 0){ printf("OpenSSL made no ClientHello: error %d\n", err); ERR_print_errors_fp(stdout); exit(2); }
	BIO_free(net);
	SSL_free(ssl);
	SSL_CTX_free(ctx);
	return n;
}

int main(void){
	static unsigned char tls[8192], quic[8192], b[8192];
	int tls_len, quic_len, n;

	tls_len = client_hello(false, "dns.google", "X25519", tls, sizeof(tls));
	packet(IPPROTO_TCP, tls, tls_len);
	check(reported("dns.google", "TCP"), "DNS over TLS");

	quic_len = client_hello(true, "dns.adguard-dns.com", "X25519", quic, sizeof(quic));
	packet(IPPROTO_UDP, quic, quic_len);
	check(reported("dns.adguard-dns.com", "UDP"), "DNS over QUIC");

	n = client_hello(true, "pq.example.net", "X25519MLKEM768", b, sizeof(b));
	packet(IPPROTO_UDP, b, n);
	check(reported("pq.example.net", "UDP"), "DNS over QUIC, a post-quantum ClientHello's first packet");

	n = client_hello(false, NULL, "X25519", b, sizeof(b));
	packet(IPPROTO_TCP, b, n);
	n = client_hello(true, NULL, "X25519", b, sizeof(b));
	packet(IPPROTO_UDP, b, n);
	packet(IPPROTO_TCP, (unsigned char*)"", 0);
	packet(IPPROTO_UDP, (unsigned char*)"", 0);
	check(messages == 0, "no SNI, or no payload: nothing sent");

	// the ClientHello in three CRYPTO frames, last piece first, as some clients shuffle it
	int body = tls_len - 5, cut[4] = { 0, 60, 130, body }, o = 0;
	for (int k = 2; k >= 0; k--){
		int len = cut[k + 1] - cut[k];
		b[o++] = 0x06;
		b[o++] = 0x40 | cut[k] >> 8; b[o++] = cut[k];
		b[o++] = 0x40 | len >> 8; b[o++] = len;
		memcpy(b + o, tls + 5 + cut[k], len);
		o += len;
		b[o++] = 0x01; // PING between them
	}
	char sni[256];
	check(dt_frames_sni(b, o, sni, sizeof(sni)) && strcmp(sni, "dns.google") == 0, "shuffled CRYPTO frames");

	srand(1);
	for (int len = 0; len < tls_len; len++){ packet(IPPROTO_TCP, tls, len); }
	for (int len = 0; len < quic_len; len++){ packet(IPPROTO_UDP, quic, len); }
	for (int i = 0; i < 200000; i++){
		int which = i % 3, len = which == 0 ? tls_len : which == 1 ? quic_len : o;
		unsigned char* from = which == 0 ? tls : which == 1 ? quic : b;
		unsigned char* bad = malloc(len);
		memcpy(bad, from, len);
		for (int k = rand() % 8; k >= 0; k--){ bad[rand() % (which == 1 && k ? 50 : len)] = rand(); } // QUIC: mostly its header, the rest is ciphertext
		if (which == 2){ dt_frames_sni(bad, 1 + rand() % len, sni, sizeof(sni)); }
		else { packet(which ? IPPROTO_UDP : IPPROTO_TCP, bad, len); }
		free(bad);
	}
	check(true, "every truncation, and 200,000 corrupted packets: no bad read or write");

	return failed;
}
