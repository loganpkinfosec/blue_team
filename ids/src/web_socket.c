/* ============================================================================
 * web_socket.c  -  WebSocket client: the IDS streams JSON to rulesrv.py      (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c; don't
 * compile it on its own.
 *
 *     web_socket ws;
 *     if (web_socket_connect(&ws, (unsigned char*)RULESET_PROVIDER_IP, (unsigned char*)"/ids/websocket") == 0){
 *         web_socket_send(&ws, json, json_len);   // as often as you like
 *         web_socket_close(&ws);
 *     }
 *
 * ws.uri says which stream the socket is (a path in rulesrv_websocket.py's
 * WS_PATHS). It points at the caller's string, so that string must outlive
 * the socket.
 *
 * The server's cert must chain to cert.pem and its subjectAltName must name the
 * host you pass (the IP, or the domain), or connect fails.
 *
 * A web_socket is not thread-safe: one per thread, or a mutex around send.
 * Testing: make test-ws
 * ========================================================================== */

#ifndef WEB_SOCKET_C
#define WEB_SOCKET_C

#include <stdint.h>         // uint64_t
#include <stdio.h>          // snprintf
#include <string.h>         // memset, memcmp, strncmp, strstr, strlen
#include <strings.h>        // strncasecmp
#include <signal.h>         // signal, SIGPIPE
#include <unistd.h>         // close
#include <netdb.h>          // getaddrinfo
#include <sys/socket.h>
#include <sys/time.h>       // struct timeval
#include <netinet/in.h>     // IPPROTO_TCP
#include <linux/tcp.h>      // TCP_USER_TIMEOUT. Not netinet/tcp.h: ids.c already includes this one, and they clash
#include <openssl/ssl.h>
#include <openssl/rand.h>   // RAND_bytes
#include <openssl/sha.h>    // SHA1
#include <openssl/evp.h>    // EVP_EncodeBlock (base64)

#ifndef WEB_SOCKET_PORT
#define WEB_SOCKET_PORT "443"                                  // rulesrv.py's port; make test-ws overrides it
#endif
#define WEB_SOCKET_TIMEOUT_SECONDS 10                          // longest a connect, read or write blocks on a silent server
#define WEB_SOCKET_DEAD_SECONDS 60                             // sent data unacknowledged this long: the connection is dead. Well over a network blip: TCP resends what a blip held up, giving up loses it
#define WEB_SOCKET_CA_FILE "cert.pem"                          // rulesrv.py's cert: the only one trusted
#define WEB_SOCKET_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" // fixed by RFC 6455
#define WEB_SOCKET_TEXT  0x1
#define WEB_SOCKET_CLOSE 0x8

typedef struct web_socket {
	int fd;
	SSL_CTX* ctx;
	SSL* ssl;
	unsigned char* uri; // which stream this socket is, e.g. "/ids/websocket"
	int open;           // handshake done: close sends a close frame first
} web_socket;

// one whole message as one frame, masked as RFC 6455 requires of clients. 0, or -1 if the connection is gone
static inline int web_socket_frame(web_socket* ws, int opcode, const unsigned char* data, size_t len){
	unsigned char buf[4096], mask[4];
	size_t b = 0;

	buf[b++] = 0x80 | opcode;                    // FIN + opcode
	if (len < 126){
		buf[b++] = 0x80 | len;                   // 0x80 = MASK bit
	}
	else if (len <= 0xFFFF){
		buf[b++] = 0x80 | 126;                   // 16-bit length follows
		buf[b++] = len >> 8;
		buf[b++] = len;
	}
	else {
		buf[b++] = 0x80 | 127;                   // 64-bit length follows
		for (int i = 7; i >= 0; i--){ buf[b++] = (uint64_t)len >> (8 * i); }
	}
	if (RAND_bytes(mask, 4) != 1){ return -1; }
	memcpy(buf + b, mask, 4);
	b += 4;

	// mask into buf, flushing when full: a small message is one TLS record, and the caller's data is left alone
	for (size_t i = 0; i < len; i++){
		buf[b++] = data[i] ^ mask[i & 3];
		if (b == sizeof(buf)){
			if (SSL_write(ws->ssl, buf, (int)b) != (int)b){ return -1; }
			b = 0;
		}
	}
	if (b && SSL_write(ws->ssl, buf, (int)b) != (int)b){ return -1; }
	return 0;
}

static inline int web_socket_send(web_socket* ws, unsigned char* json, size_t json_len){
	return web_socket_frame(ws, WEB_SOCKET_TEXT, json, json_len);
}

// safe to call twice, and after a failed connect
static inline void web_socket_close(web_socket* ws){
	if (ws->open){ web_socket_frame(ws, WEB_SOCKET_CLOSE, (const unsigned char*)"\x03\xe8", 2); } // status 1000: normal
	if (ws->ssl){
		if (SSL_is_init_finished(ws->ssl)){ SSL_shutdown(ws->ssl); }
		SSL_free(ws->ssl);
	}
	if (ws->fd >= 0){ close(ws->fd); }
	if (ws->ctx){ SSL_CTX_free(ws->ctx); }
	memset(ws, 0, sizeof(*ws));
	ws->fd = -1;
}

// host: an IP or a domain. uri: the stream's path. 0, or -1 with nothing left open
static inline int web_socket_connect(web_socket* ws, unsigned char* host, unsigned char* uri){

	memset(ws, 0, sizeof(*ws));
	ws->fd = -1;
	signal(SIGPIPE, SIG_IGN); // a write after the server hangs up raises SIGPIPE, which would kill the IDS

	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res;
	if (getaddrinfo((char*)host, WEB_SOCKET_PORT, &hints, &res) != 0){ return -1; }
	for (struct addrinfo* ai = res; ai; ai = ai->ai_next){ // try each address the name resolved to
		ws->fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (ws->fd < 0){ continue; }
		// a server that vanishes without closing (power, a firewall) sends no error: without these a write blocks about 15 min, a handshake forever
		struct timeval wait = { .tv_sec = WEB_SOCKET_TIMEOUT_SECONDS };
		unsigned int unacked_ms = WEB_SOCKET_DEAD_SECONDS * 1000;
		setsockopt(ws->fd, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait)); // connect() too
		setsockopt(ws->fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
		setsockopt(ws->fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &unacked_ms, sizeof(unacked_ms));
		if (connect(ws->fd, ai->ai_addr, ai->ai_addrlen) == 0){ break; }
		close(ws->fd);
		ws->fd = -1;
	}
	freeaddrinfo(res);
	if (ws->fd < 0){ return -1; }

	ws->ctx = SSL_CTX_new(TLS_client_method());
	if (!ws->ctx){ goto fail; }
	SSL_CTX_set_min_proto_version(ws->ctx, TLS1_2_VERSION);
	if (SSL_CTX_load_verify_locations(ws->ctx, WEB_SOCKET_CA_FILE, NULL) != 1){ goto fail; }
	SSL_CTX_set_verify(ws->ctx, SSL_VERIFY_PEER, NULL);
	ws->ssl = SSL_new(ws->ctx);
	if (!ws->ssl){ goto fail; }
	// the cert must name host: as an IP if it parses as one, else as a DNS name, which also goes in SNI (RFC 6066 bars IPs there)
	if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ws->ssl), (char*)host) != 1){
		if (SSL_set1_host(ws->ssl, (char*)host) != 1 || SSL_set_tlsext_host_name(ws->ssl, (char*)host) != 1){ goto fail; }
	}
	SSL_set_fd(ws->ssl, ws->fd);
	if (SSL_connect(ws->ssl) != 1){ goto fail; }

	// Sec-WebSocket-Key: base64 of 16 random bytes
	unsigned char nonce[16], key[25];
	if (RAND_bytes(nonce, sizeof(nonce)) != 1){ goto fail; }
	EVP_EncodeBlock(key, nonce, sizeof(nonce)); // 24 chars + NUL

	char req[1024];
	int n = snprintf(req, sizeof(req),
		"GET %s HTTP/1.1\r\n"
		"Host: %s\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Key: %s\r\n"
		"Sec-WebSocket-Version: 13\r\n"
		"\r\n", (char*)uri, (char*)host, (char*)key);
	if (n <= 0 || n >= (int)sizeof(req) || SSL_write(ws->ssl, req, n) != n){ goto fail; }

	// read the response a byte at a time so we stop exactly at the blank line
	char resp[2048];
	int got = 0;
	for (;;){
		if (got == (int)sizeof(resp) - 1){ goto fail; } // headers too big
		if (SSL_read(ws->ssl, resp + got, 1) != 1){ goto fail; }
		got++;
		if (got >= 4 && memcmp(resp + got - 4, "\r\n\r\n", 4) == 0){ break; }
	}
	resp[got] = 0x00;
	if (strncmp(resp, "HTTP/1.1 101", 12) != 0){ goto fail; } // 404: uri isn't in WS_PATHS

	// Sec-WebSocket-Accept must be base64(SHA1(key + GUID)): proves a WebSocket server answered, not a cache
	char concat[64];
	unsigned char sha[SHA_DIGEST_LENGTH], expect[29];
	snprintf(concat, sizeof(concat), "%s" WEB_SOCKET_GUID, (char*)key);
	SHA1((unsigned char*)concat, strlen(concat), sha);
	EVP_EncodeBlock(expect, sha, SHA_DIGEST_LENGTH); // 28 chars + NUL
	const char* accept = NULL;
	for (const char* p = strstr(resp, "\r\n"); p && !accept; p = strstr(p + 2, "\r\n")){ // header names ignore case
		if (strncasecmp(p + 2, "Sec-WebSocket-Accept:", 21) == 0){ accept = p + 23; }
	}
	while (accept && *accept == ' '){ accept++; }
	if (!accept || strncmp(accept, (char*)expect, 28) != 0){ goto fail; }

	ws->uri = uri;
	ws->open = 1;
	return 0;
fail:
	web_socket_close(ws);
	return -1;
}

// json builder function


static inline void connect_to_ids_websocket(web_socket* ws){
	int connected = -1; 
	do{
		connected = web_socket_connect(ws, (unsigned char*)"3.91.194.13", (unsigned char*)"/ids/websocket");
		sleep(1); // breathe
	} while (connected != 0x00);
}


#endif // WEB_SOCKET_C
