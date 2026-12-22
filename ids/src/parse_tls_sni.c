/* ============================================================================
 * parse_tls_sni.c  -  prints the TLS SNI from a ClientHello      (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c; don't
 * compile it on its own.
 *
 * tls_sni(l7, len, sni, cap) takes the bytes after the TCP header. If they are a TLS
 * ClientHello with a server name, it copies the name into sni and returns true.
 * track_tls_snis_and_clear_text_http_domains() is HTTPS_WORKER's handler: it prints
 * "sni: <name>". dns_tls_sni.c (the injestor) uses tls_sni() for port 853.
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

#include <stdbool.h>
#include <stdio.h>      // printf
#include <netinet/in.h> // IPPROTO_TCP

static inline int read_be16(unsigned char* p){ // 2 bytes, network order
	return (p[0] << 8) | p[1];
}

static inline unsigned be16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }


/* b = bytes starting at the 0x16, len = bytes actually in the buffer (never more).
 * Returns the offset of the server_name extension header (type 00 00), or -1.
 * Hostname length is at ret+7 (2 bytes), hostname at ret+9 (NOT NUL-terminated). */
static inline int sni_offset(const uint8_t *b, size_t len)
{
    size_t p, end;

    if (len < 44 || b[0] != 0x16 || b[5] != 0x01)    /* handshake + ClientHello */
        return -1;

    end = 5 + be16(b + 3);                           /* don't read past the record */
    if (end < len) len = end;

    p = 43;
    p += 1 + b[p];                                   /* session ID */
    if (p + 2 > len) return -1;
    p += 2 + be16(b + p);                            /* cipher suites */
    if (p + 1 > len) return -1;
    p += 1 + b[p];                                   /* compression methods */
    if (p + 2 > len) return -1;
    end = p + 2 + be16(b + p);                       /* end of extensions */
    if (end > len) end = len;                        /* truncated segment: scan what we have */
    p += 2;                                          /* first extension */

    while (p + 4 <= end) {
        if (be16(b + p) == 0x0000)                   /* server_name */
            return p + 9 <= end ? (int)p : -1;
        p += 4 + be16(b + p + 2);
    }
    return -1;
}

// true and the name in sni (cut to cap - 1 bytes) if start_of_L7 is a ClientHello with one. len = bytes in start_of_L7: never read past it
static inline bool tls_sni(unsigned char* start_of_L7, long long len, char* sni, size_t cap){
	if (len <= 0 || start_of_L7[0x00] != TLS_SNI_CLIENT_HELLO_HANDSHAKE){ return false; }

	int sni_off = sni_offset(start_of_L7, (size_t)len);
	if (sni_off < 0){ return false; }                                   // not a ClientHello, no SNI, or SNI not in this packet

	size_t host_len = be16(start_of_L7 + sni_off + 7);                  // hostname length @ ext+7
	unsigned char* host = start_of_L7 + sni_off + 9;                    // hostname @ ext+9, NOT NUL-terminated
	if ((size_t)sni_off + 9 + host_len > (size_t)len){ return false; }  // name runs past this packet
	if (host_len > cap - 1){ host_len = cap - 1; }

	for (size_t i = 0; i < host_len; i++){
		sni[i] = (host[i] >= 0x20 && host[i] < 0x7f) ? (char)host[i] : '.'; // wire data: no terminal escapes
	}
	sni[host_len] = 0x00;
	return true;
}

// HTTPS_WORKER's handler. len = bytes in start_of_L7 (from the worker queue)
static inline void track_tls_snis_and_clear_text_http_domains(unsigned char* start_of_L7, long long len){
	char sni[256];
	if (tls_sni(start_of_L7, len, sni, sizeof(sni))){ printf("sni: %s\n", sni); }
}

#endif // PARSE_TLS_SNI_C
