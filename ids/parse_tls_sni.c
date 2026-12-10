/* ============================================================================
 * parse_tls_sni.c  -  prints the TLS SNI from a ClientHello      (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c; don't
 * compile it on its own.
 *
 * print_tls_sni(frame, len) takes a whole Ethernet frame that the capture loop
 * already knows is IPv4. If it carries a TLS ClientHello with a server name, it
 * prints "sni: <name>". Anything else returns quietly.
 *
 * It only reads the bytes it needs to reach the SNI. It reads single bytes rather
 * than header structs, so how the frame sits in memory doesn't matter. Every
 * length comes off the wire, so each one is checked against len before use.
 *
 * Limit: it sees one packet. A ClientHello too big for one packet (common with
 * post-quantum key shares) is missed if its SNI landed in the second packet.
 * ========================================================================== */

#ifndef PARSE_TLS_SNI_C
#define PARSE_TLS_SNI_C

#include <stdio.h>      // printf
#include <netinet/in.h> // IPPROTO_TCP

static inline int read_be16(unsigned char* p){ // 2 bytes, network order
	return (p[0] << 8) | p[1];
}

static inline void print_tls_sni(unsigned char* f, long long len){
	long long i = 14;                                         // skip the Ethernet header
	if (len < i + 20 || f[i + 9] != IPPROTO_TCP){ return; }   // QUIC (UDP) encrypts its ClientHello too
	i += (f[i] & 0x0F) * 4;                                   // skip the IP header
	if (len < i + 20){ return; }
	i += (f[i + 12] >> 4) * 4;                                // skip the TCP header
	if (len < i + 6 || f[i] != 0x16 || f[i + 5] != 0x01){ return; } // a TLS handshake record holding a ClientHello

	i += 5 + 4 + 2 + 32;                                      // record header, handshake header, version, random
	if (len < i + 1){ return; }  i += 1 + f[i];               // session id
	if (len < i + 2){ return; }  i += 2 + read_be16(f + i);   // cipher suites
	if (len < i + 1){ return; }  i += 1 + f[i];               // compression methods
	if (len < i + 2){ return; }
	long long end = i + 2 + read_be16(f + i);                 // end of the extensions
	if (end > len){ end = len; }                              // the rest is in the next packet
	i += 2;

	while (i + 4 <= end){                                     // each extension: type(2) length(2) body
		int type = read_be16(f + i);
		int ext_len = read_be16(f + i + 2);
		i += 4;
		if (type == 0x0000){                                  // server_name: list length(2) name type(1) name length(2) name
			if (end < i + 5){ return; }
			int name_len = read_be16(f + i + 3);
			if (end < i + 5 + name_len || name_len > 255){ return; }
			char sni[256];
			for (int k = 0; k < name_len; k++){
				unsigned char c = f[i + 5 + k];
				sni[k] = (c > 0x20 && c < 0x7F) ? c : '?';   // the name is attacker-controlled: keep escape codes off the terminal
			}
			sni[name_len] = 0x00;
			printf("sni: %s\n", sni);
			return;
		}
		i += ext_len;
	}
}

#endif // PARSE_TLS_SNI_C
