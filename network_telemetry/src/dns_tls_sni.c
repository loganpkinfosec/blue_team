/* ============================================================================
 * dns_tls_sni.c  -  the SNI of encrypted DNS on port 853, sent over a WebSocket   (written by Claude)
 *
 * Import file: every function is static inline. #include it after parse_tls_sni.c
 * (tls_sni) and web_socket_reconnect.c, and before multi_thread.c (DNS_TLS_WORKER
 * calls its handler); don't compile it on its own.
 *
 *     dns_tls_init(ws);                                              // once, in main(), before start_all_workers()
 *     post_packet(&workers[DNS_TLS_WORKER], (unsigned char*)l3);     // capture loop: TCP and UDP packets to port 853, from the IP header
 *
 * For each ClientHello with a server name it sends
 *     {"sni":[{"sni":"dns.google","src":"10.0.0.5","dst_ip":"8.8.8.8","dst_port":"853","src_port":"59922","transport_protocol":"TCP"}]}
 *     TCP = DNS over TLS (RFC 7858): the ClientHello is in the clear.
 *     UDP = DNS over QUIC (RFC 9250): it's inside a QUIC Initial packet, encrypted with keys made from the
 *           packet's own connection ID and a salt printed in RFC 9001, so anyone who sees the packet can open it.
 * Only the client sends a ClientHello, so the capture loop only posts packets going to 853.
 *
 * It runs on DNS_TLS_WORKER's thread, which owns ws: nothing else may send on it.
 * It reads single bytes, not header structs, and only the fields on the way to the SNI. Every
 * length comes off the wire, so each one is checked before use.
 *
 * Limits: it sees one packet, like parse_tls_sni.c. A ClientHello split over two (common with
 * post-quantum key shares) is missed if its SNI isn't in the first. QUIC version 1 only.
 * An SNI found while the server is down is lost.
 * Testing: make test-sni
 * ========================================================================== */

#ifndef DNS_TLS_SNI_C
#define DNS_TLS_SNI_C

#include <stdbool.h>
#include <stdio.h>        // snprintf
#include <string.h>       // memcpy, memcmp, memset, strlen
#include <arpa/inet.h>    // inet_ntop
#include <openssl/evp.h>  // AES
#include <openssl/hmac.h>

#define DT_HELLO_MAX 4096 // most of a ClientHello we put back together: one packet's worth and then some

static web_socket* dt_ws;

static inline void dns_tls_init(web_socket* ws){ dt_ws = ws; }

// ip = the IPv4 header, l4 = the TCP or UDP header: both start with the source then the destination port
static inline void dt_send(unsigned char* ip, unsigned char* l4, const char* transport_protocol, char* sni){
	char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN], src_port[6], dst_port[6];
	inet_ntop(AF_INET, ip + 12, src, sizeof(src));
	inet_ntop(AF_INET, ip + 16, dst, sizeof(dst));
	snprintf(src_port, sizeof(src_port), "%u", be16(l4));
	snprintf(dst_port, sizeof(dst_port), "%u", be16(l4 + 2));

	const char* pairs[] = { "sni", sni, "src", src, "dst_ip", dst, "dst_port", dst_port, "src_port", src_port, "transport_protocol", transport_protocol };
	unsigned char json[2048]; // sni is at most 255 bytes and json_escape() at most doubles its printable ones
	int off = json_builder((unsigned char*)"sni", (unsigned char**)pairs, sizeof(pairs) / sizeof(pairs[0]), json, 0);
	web_socket_send_or_reconnect(dt_ws, json, json_terminate(json, off));
}

// a QUIC variable-length integer: the first byte's top 2 bits say 1, 2, 4 or 8 bytes. Moves *p past it. -1 if it runs past end
static inline long long dt_varint(unsigned char** p, unsigned char* end){
	if (*p >= end || end - *p < 1 << (**p >> 6)){ return -1; }
	int more = (1 << (**p >> 6)) - 1;
	long long v = *(*p)++ & 0x3F;
	while (more--){ v = v << 8 | *(*p)++; }
	return v;
}

// TLS 1.3's HKDF-Expand-Label with no context. out_len <= 32, so it's a single HMAC
static inline bool dt_expand(unsigned char secret[32], const char* label, unsigned char* out, int out_len){
	unsigned char info[32], block[32];
	int label_len = strlen(label), n = 0;
	info[n++] = 0;
	info[n++] = out_len;
	info[n++] = 6 + label_len;
	memcpy(info + n, "tls13 ", 6);
	memcpy(info + n + 6, label, label_len);
	n += 6 + label_len;
	info[n++] = 0; // no context
	info[n++] = 1; // first block
	if (!HMAC(EVP_sha256(), secret, 32, info, n, block, NULL)){ return false; }
	memcpy(out, block, out_len);
	return true;
}

// Decrypts a client's QUIC v1 Initial packet where it lies (RFC 9001 5). Returns the length of the frames inside and
// points *frames at them, or -1: not an Initial, cut short, or it doesn't decrypt (the auth tag covers header and payload)
static inline long long dt_open_initial(unsigned char* b, long long len, unsigned char** frames){
	static const unsigned char salt[20] = { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a };
	unsigned char *p = b + 5, *end = b + len;

	if (len < 7 || (b[0] & 0xF0) != 0xC0 || memcmp(b + 1, "\x00\x00\x00\x01", 4) != 0){ return -1; } // long header, type Initial, version 1
	int dcid_len = *p++;
	if (dcid_len > 20 || end - p < dcid_len + 1){ return -1; }
	unsigned char* dcid = p;
	p += dcid_len;
	int scid_len = *p++;
	if (scid_len > 20 || end - p < scid_len){ return -1; }
	p += scid_len;
	long long token_len = dt_varint(&p, end);
	if (token_len < 0 || token_len > end - p){ return -1; }
	p += token_len;
	long long length = dt_varint(&p, end);             // packet number + frames + 16 byte tag
	if (length < 4 + 16 || length > end - p){ return -1; } // p = the packet number

	unsigned char initial[32], client[32], key[16], iv[12], hp[16], mask[32], tail[16];
	if (!HMAC(EVP_sha256(), salt, sizeof(salt), dcid, dcid_len, initial, NULL) || !dt_expand(initial, "client in", client, 32)
		|| !dt_expand(client, "quic key", key, 16) || !dt_expand(client, "quic iv", iv, 12) || !dt_expand(client, "quic hp", hp, 16)){ return -1; }

	EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
	if (!ctx){ return -1; }
	long long result = -1;
	int n;
	// header protection hides the packet number and its length: undo it with a mask made from 16 bytes of the ciphertext
	if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, hp, NULL) != 1 || EVP_EncryptUpdate(ctx, mask, &n, p + 4, 16) != 1){ goto done; }
	b[0] ^= mask[0] & 0x0F;
	int pn_len = (b[0] & 0x03) + 1;
	for (int i = 0; i < pn_len; i++){
		p[i] ^= mask[1 + i];
		iv[12 - pn_len + i] ^= p[i]; // the nonce is the iv XOR the packet number
	}
	unsigned char* payload = p + pn_len;
	int payload_len = length - pn_len - 16;
	EVP_CIPHER_CTX_reset(ctx);
	if (EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv) == 1
		&& EVP_DecryptUpdate(ctx, NULL, &n, b, payload - b) == 1
		&& EVP_DecryptUpdate(ctx, payload, &n, payload, payload_len) == 1
		&& EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, payload + payload_len) == 1
		&& EVP_DecryptFinal_ex(ctx, tail, &n) == 1){
		*frames = payload;
		result = payload_len;
	}
done:
	EVP_CIPHER_CTX_free(ctx);
	return result;
}

// the SNI in an Initial's decrypted frames: puts the ClientHello back together, then it's plain TLS
static inline bool dt_frames_sni(unsigned char* p, long long len, char* sni, size_t cap){
	unsigned char hello[5 + DT_HELLO_MAX] = { TLS_SNI_CLIENT_HELLO_HANDSHAKE, 0x03, 0x01 }; // QUIC leaves out the 5 byte TLS record header tls_sni() expects
	bool have[DT_HELLO_MAX] = { false };
	unsigned char* end = p + len;
	while (p < end){
		int type = *p++;
		if (type == 0x00 || type == 0x01){ continue; } // PADDING, PING
		if (type != 0x06){ break; }                    // not CRYPTO: a first packet has nothing else we need
		long long at = dt_varint(&p, end), n = dt_varint(&p, end);
		if (at < 0 || n < 0 || n > end - p){ break; }
		if (at + n <= DT_HELLO_MAX){                   // clients cut the ClientHello up and shuffle the pieces
			memcpy(hello + 5 + at, p, n);
			memset(have + at, true, n);
		}
		p += n;
	}
	int got = 0;
	while (got < DT_HELLO_MAX && have[got]){ got++; }  // up to the first gap
	hello[3] = got >> 8;
	hello[4] = got;
	return tls_sni(hello, 5 + got, sni, cap);
}

// the SNI in a UDP payload that is a QUIC Initial. Overwrites the packet: the worker's copy is ours until the handler returns
static inline bool dt_quic_sni(unsigned char* l7, long long len, char* sni, size_t cap){
	unsigned char* frames;
	len = dt_open_initial(l7, len, &frames);
	return len >= 0 && dt_frames_sni(frames, len, sni, cap);
}

// DNS_TLS_WORKER's handler. ip = the IPv4 header onward, len = bytes in ip (the capture loop already checked ihl >= 5)
static inline void dns_tls_worker_packet(unsigned char* ip, long long len){
	char sni[256];
	int l3_len = (ip[0] & 0x0F) * 4;
	unsigned char* l4 = ip + l3_len;
	if (len < l3_len + (ip[9] == IPPROTO_TCP ? 20 : 8)){ return; } // no whole TCP / UDP header

	if (ip[9] == IPPROTO_TCP){
		int l4_len = (l4[12] >> 4) * 4;
		if (l4_len >= 20 && tls_sni(l4 + l4_len, len - l3_len - l4_len, sni, sizeof(sni))){ dt_send(ip, l4, "TCP", sni); }
	}
	else if (dt_quic_sni(l4 + 8, len - l3_len - 8, sni, sizeof(sni))){ dt_send(ip, l4, "UDP", sni); }
}

#endif // DNS_TLS_SNI_C
