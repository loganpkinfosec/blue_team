/* ============================================================================
 * web_socket.c  -  WebSocket client: kp_ship streams kp.ko's lines to the SIEM   (written by Claude)
 *
 * The IDS's client (ids/src/web_socket.c), with what the SIEM's
 * wss://<host>/hook/<token> needs on top of it:
 *   - host, port and path come from one URI (WEBHOOK_URI), not from #defines;
 *   - the server's cert must chain to the CA file you name, or to the
 *     system's CAs if you name none;
 *   - frames are queued and written together, so one TLS write carries many;
 *   - it reads what the server sends: the SIEM answers every message, pings a
 *     quiet connection and may close it. rulesrv.py sends the IDS nothing.
 *
 * Import file: every function is static inline. #include it in kp_ship.c.
 * It is userspace code: kp.c is a kernel module and can't use OpenSSL.
 *
 *     web_socket_uri u;
 *     static web_socket ws;   // 128 KiB of buffers: not on the stack
 *     if (web_socket_parse_uri("wss://gaia:8080/hook/<token>", &u) == 0 && web_socket_connect(&ws, &u, NULL) == 0){
 *         web_socket_send(&ws, json, json_len);   // or web_socket_queue() several, then web_socket_flush()
 *         web_socket_close(&ws);
 *     }
 *
 * Not thread-safe: one web_socket per thread. After a failed call ws->err
 * says why. It never holds the path, which for the SIEM is the webhook's
 * secret token.
 * ========================================================================== */

#ifndef WEB_SOCKET_C
#define WEB_SOCKET_C

#include <errno.h>
#include <signal.h>         // signal, SIGPIPE
#include <stdint.h>         // uint64_t
#include <stdio.h>          // snprintf
#include <string.h>         // memcpy, memchr, strcspn, strncmp, strstr, strlen
#include <strings.h>        // strncasecmp
#include <time.h>           // clock_gettime
#include <unistd.h>         // close
#include <netdb.h>          // getaddrinfo
#include <netinet/in.h>     // IPPROTO_TCP
#include <netinet/tcp.h>    // TCP_NODELAY
#include <sys/socket.h>
#include <sys/time.h>       // struct timeval
#include <openssl/ssl.h>
#include <openssl/err.h>    // ERR_get_error
#include <openssl/rand.h>   // RAND_bytes
#include <openssl/sha.h>    // SHA1
#include <openssl/evp.h>    // EVP_EncodeBlock (base64)
#include <openssl/crypto.h> // OPENSSL_cleanse

#define WEB_SOCKET_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" // fixed by RFC 6455
#define WEB_SOCKET_TEXT   0x1
#define WEB_SOCKET_BINARY 0x2
#define WEB_SOCKET_CLOSE  0x8
#define WEB_SOCKET_PING   0x9
#define WEB_SOCKET_PONG   0xA
#define WEB_SOCKET_TIMEOUT_SECS 30   // longest connect(), TLS read or TLS write: a server that stops answering can't hang the caller
#define WEB_SOCKET_BUF (64 * 1024)   // each way: frames queued to go out, a partial frame come in

typedef struct web_socket_uri {
	char host[256];   // a DNS name or an IP; an IPv6 one without its []
	char port[6];
	char path[2048];  // what goes in the GET line: the path and any ?query
	int ipv6;         // the host was [..]: the Host: header needs the brackets back
} web_socket_uri;

typedef struct web_socket {
	int fd;
	SSL_CTX* ctx;
	SSL* ssl;
	int open;              // handshake done and nothing has failed since: close says goodbye with a close frame
	time_t rx_at;          // CLOCK_MONOTONIC second the server last sent anything
	char err[256];         // why the last call failed
	size_t out_len, in_len;
	unsigned char out[WEB_SOCKET_BUF];  // frames queued by web_socket_queue(), written by web_socket_flush()
	unsigned char in[WEB_SOCKET_BUF];   // read, not yet a whole frame
} web_socket;

// called for each text or binary message from the server. 0, or -1 to drop the connection (set ws->err first)
typedef int (*web_socket_on_message)(void* arg, unsigned char* data, size_t len);

static inline time_t web_socket_now(void){
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec;
}

// ws->err from what OpenSSL and errno say about the call that just failed
static inline void web_socket_tls_err(web_socket* ws, const char* what){
	int sys = errno;
	unsigned long e = ERR_get_error();
	long v = ws->ssl ? SSL_get_verify_result(ws->ssl) : X509_V_OK;

	if (v != X509_V_OK){
		snprintf(ws->err, sizeof(ws->err), "%s: the server's certificate: %s", what, X509_verify_cert_error_string(v));
	}
	else if (e){
		char b[160];
		ERR_error_string_n(e, b, sizeof(b));
		snprintf(ws->err, sizeof(ws->err), "%s: %s", what, b);
	}
	else {
		snprintf(ws->err, sizeof(ws->err), "%s: %s", what, sys == EAGAIN ? "timed out" : sys ? strerror(sys) : "connection closed");
	}
	ERR_clear_error();
}

// anything else could break the Host: header or the request line
static inline int web_socket_host_char(unsigned char c, int ipv6){
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'){ return 1; }
	return ipv6 && c == ':';
}

// wss://host[:port][/path][?query]. 0, or -1: not wss://, a user@, a bad host or port, or too long
static inline int web_socket_parse_uri(const char* s, web_socket_uri* u){
	memset(u, 0, sizeof(*u));
	if (strncasecmp(s, "wss://", 6) != 0){ return -1; }
	s += 6;

	size_t a = strcspn(s, "/?#"), hl;   // the authority: host[:port]
	const char *h = s, *port = NULL;
	if (*s == '['){
		const char* e = memchr(s, ']', a);
		if (!e){ return -1; }
		h = s + 1;
		hl = e - h;
		u->ipv6 = 1;
		if (e + 1 < s + a){
			if (e[1] != ':'){ return -1; }
			port = e + 2;
		}
	}
	else {
		const char* c = memchr(s, ':', a);
		hl = c ? (size_t)(c - s) : a;
		if (c){ port = c + 1; }
	}
	if (hl == 0 || hl >= sizeof(u->host)){ return -1; }
	for (size_t i = 0; i < hl; i++){
		if (!web_socket_host_char(h[i], u->ipv6)){ return -1; } // user@host fails here
	}
	memcpy(u->host, h, hl);

	if (port){
		size_t pl = s + a - port;
		unsigned v = 0;
		if (pl == 0 || pl > 5){ return -1; }
		for (size_t i = 0; i < pl; i++){
			if (port[i] < '0' || port[i] > '9'){ return -1; }
			v = v * 10 + (port[i] - '0');
		}
		if (v == 0 || v > 65535){ return -1; }
		snprintf(u->port, sizeof(u->port), "%u", v);
	}
	else {
		memcpy(u->port, "443", 4);
	}

	const char* p = s + a;
	size_t pl = strcspn(p, "#"), o = 0; // a #fragment is never sent
	if (pl + 2 > sizeof(u->path)){ return -1; }
	if (*p != '/'){ u->path[o++] = '/'; } // wss://host or wss://host?x
	for (size_t i = 0; i < pl; i++){
		unsigned char c = p[i];
		if (c <= 0x20 || c >= 0x7F){ return -1; } // a space, CR or LF would end the request line early
		u->path[o++] = c;
	}
	u->path[o] = 0x00;
	return 0;
}

// writes every queued frame. 0, or -1 (the connection is gone)
static inline int web_socket_flush(web_socket* ws){
	size_t off = 0;
	while (off < ws->out_len){
		errno = 0;
		int n = SSL_write(ws->ssl, ws->out + off, (int)(ws->out_len - off));
		if (n <= 0){
			web_socket_tls_err(ws, "writing");
			ws->open = 0;
			ws->out_len = 0;
			return -1;
		}
		off += (size_t)n;
	}
	ws->out_len = 0;
	return 0;
}

// queues one whole message as one frame, masked as RFC 6455 requires of clients; flushes first if the queue is full. 0, or -1
static inline int web_socket_queue(web_socket* ws, int opcode, const unsigned char* data, size_t len){
	size_t h = 2 + (len < 126 ? 0 : len <= 0xFFFF ? 2 : 8) + 4;
	unsigned char mask[4];

	if (h + len > sizeof(ws->out)){
		snprintf(ws->err, sizeof(ws->err), "a %zu-byte message is too big to send", len);
		return -1;
	}
	if (ws->out_len + h + len > sizeof(ws->out) && web_socket_flush(ws) != 0){ return -1; }
	if (RAND_bytes(mask, 4) != 1){
		snprintf(ws->err, sizeof(ws->err), "no randomness for the frame mask");
		return -1;
	}

	unsigned char* b = ws->out + ws->out_len;
	size_t i = 0;
	b[i++] = 0x80 | opcode;                    // FIN + opcode
	if (len < 126){
		b[i++] = 0x80 | len;                   // 0x80 = MASK bit
	}
	else if (len <= 0xFFFF){
		b[i++] = 0x80 | 126;                   // 16-bit length follows
		b[i++] = len >> 8;
		b[i++] = len;
	}
	else {
		b[i++] = 0x80 | 127;                   // 64-bit length follows
		for (int k = 7; k >= 0; k--){ b[i++] = (uint64_t)len >> (8 * k); }
	}
	memcpy(b + i, mask, 4);
	i += 4;
	for (size_t k = 0; k < len; k++){ b[i + k] = data[k] ^ mask[k & 3]; }
	ws->out_len += i + len;
	return 0;
}

// one text message, written now (what the IDS's web_socket_send does). 0, or -1
static inline int web_socket_send(web_socket* ws, const unsigned char* json, size_t json_len){
	if (web_socket_queue(ws, WEB_SOCKET_TEXT, json, json_len) != 0){ return -1; }
	return web_socket_flush(ws);
}

// handles every whole frame in ws->in and keeps a partial one for the next read. 0, or -1 (closed, or a frame we can't take)
static inline int web_socket_frames(web_socket* ws, web_socket_on_message cb, void* arg){
	size_t off = 0;
	int ret = 0;

	while (ret == 0 && ws->in_len - off >= 2){
		const unsigned char* f = ws->in + off;
		size_t avail = ws->in_len - off, h = 2;
		uint64_t len = f[1] & 0x7F;

		if (f[1] & 0x80){ snprintf(ws->err, sizeof(ws->err), "the server sent a masked frame"); ret = -1; break; } // RFC 6455 5.1
		if ((f[0] & 0x70) || !(f[0] & 0x80)){ snprintf(ws->err, sizeof(ws->err), "the server sent a fragment, or used an extension"); ret = -1; break; } // neither was asked for
		if (len == 126){
			if (avail < 4){ break; }
			len = (uint64_t)f[2] << 8 | f[3];
			h = 4;
		}
		else if (len == 127){
			if (avail < 10){ break; }
			len = 0;
			for (int i = 0; i < 8; i++){ len = len << 8 | f[2 + i]; }
			h = 10;
		}
		if (len > sizeof(ws->in) - h){ snprintf(ws->err, sizeof(ws->err), "the server sent a %llu-byte frame", (unsigned long long)len); ret = -1; break; }
		if (avail < h + len){ break; }

		unsigned char* p = ws->in + off + h;
		int op = f[0] & 0x0F;
		off += h + len;
		switch (op){
		case WEB_SOCKET_TEXT:
		case WEB_SOCKET_BINARY:
			if (cb(arg, p, (size_t)len) != 0){ ret = -1; }
			break;
		case WEB_SOCKET_PING: // answered with the same payload (RFC 6455 5.5.2)
			if (len > 125 || web_socket_queue(ws, WEB_SOCKET_PONG, p, len) != 0 || web_socket_flush(ws) != 0){ ret = -1; }
			break;
		case WEB_SOCKET_PONG:
			break;
		case WEB_SOCKET_CLOSE: // echo its status code, as the RFC asks, and that's the end
			snprintf(ws->err, sizeof(ws->err), "the server closed the WebSocket (status %u)", len >= 2 ? (unsigned)(p[0] << 8 | p[1]) : 1005);
			if (ws->open){
				ws->open = 0;
				if (web_socket_queue(ws, WEB_SOCKET_CLOSE, p, len >= 2 ? 2 : 0) == 0){ web_socket_flush(ws); }
			}
			ret = -1;
			break;
		default:
			snprintf(ws->err, sizeof(ws->err), "the server sent opcode %d", op);
			ret = -1;
		}
	}
	memmove(ws->in, ws->in + off, ws->in_len - off);
	ws->in_len -= off;
	return ret;
}

// call when poll() says ws->fd is readable, or SSL_pending(ws->ssl) > 0. Hands each message to cb and answers pings itself. 0 = still open, -1 = done with
static inline int web_socket_read(web_socket* ws, web_socket_on_message cb, void* arg){
	do {
		errno = 0;
		int got = SSL_read(ws->ssl, ws->in + ws->in_len, (int)(sizeof(ws->in) - ws->in_len));
		if (got <= 0){
			int e = SSL_get_error(ws->ssl, got);
			if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE){ return 0; } // a TLS record that wasn't data (a session ticket), or not all of one yet
			if (e == SSL_ERROR_ZERO_RETURN){ snprintf(ws->err, sizeof(ws->err), "the server closed the connection"); }
			else { web_socket_tls_err(ws, "reading"); }
			ws->open = 0;
			return -1;
		}
		ws->rx_at = web_socket_now();
		ws->in_len += (size_t)got;
		if (web_socket_frames(ws, cb, arg) != 0){ return -1; }
	} while (SSL_pending(ws->ssl) > 0);
	return 0;
}

// safe to call twice, and after a failed connect. Keeps ws->err
static inline void web_socket_close(web_socket* ws){
	if (ws->open){ // still healthy: a close frame (status 1000: normal), then TLS's close_notify
		ws->open = 0;
		if (web_socket_queue(ws, WEB_SOCKET_CLOSE, (const unsigned char*)"\x03\xe8", 2) == 0 && web_socket_flush(ws) == 0){ SSL_shutdown(ws->ssl); }
	}
	if (ws->ssl){ SSL_free(ws->ssl); }
	if (ws->fd >= 0){ close(ws->fd); }
	if (ws->ctx){ SSL_CTX_free(ws->ctx); }
	ws->ssl = NULL;
	ws->ctx = NULL;
	ws->fd = -1;
	ws->out_len = ws->in_len = 0;
}

// ca_file: PEM file the server's cert must chain to; NULL: the system's CAs. 0, or -1 with ws->err set and nothing left open
static inline int web_socket_connect(web_socket* ws, const web_socket_uri* u, const char* ca_file){
	ws->fd = -1;
	ws->ctx = NULL;
	ws->ssl = NULL;
	ws->open = 0;
	ws->out_len = ws->in_len = 0;
	ws->err[0] = 0x00;
	ERR_clear_error();
	signal(SIGPIPE, SIG_IGN); // a write after the server hangs up raises SIGPIPE, which would kill the caller

	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res;
	int g = getaddrinfo(u->host, u->port, &hints, &res);
	if (g != 0){
		snprintf(ws->err, sizeof(ws->err), "resolving %.200s: %s", u->host, gai_strerror(g));
		return -1;
	}
	struct timeval tv = { .tv_sec = WEB_SOCKET_TIMEOUT_SECS };
	for (struct addrinfo* ai = res; ai; ai = ai->ai_next){ // try each address the name resolved to
		ws->fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
		if (ws->fd < 0){ continue; }
		// before connect(), which Linux also times out by SO_SNDTIMEO
		setsockopt(ws->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		setsockopt(ws->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		if (connect(ws->fd, ai->ai_addr, ai->ai_addrlen) == 0){
			// frames are batched into whole writes already; Nagle would hold each write back until the last one is ACKed
			int one = 1;
			setsockopt(ws->fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			break;
		}
		snprintf(ws->err, sizeof(ws->err), "connect: %s", errno == EINPROGRESS ? "timed out" : strerror(errno));
		close(ws->fd);
		ws->fd = -1;
	}
	freeaddrinfo(res);
	if (ws->fd < 0){
		if (!ws->err[0]){ snprintf(ws->err, sizeof(ws->err), "socket: %s", strerror(errno)); }
		return -1;
	}

	ws->ctx = SSL_CTX_new(TLS_client_method());
	if (!ws->ctx){ web_socket_tls_err(ws, "TLS"); goto fail; }
	SSL_CTX_set_min_proto_version(ws->ctx, TLS1_2_VERSION);
	if ((ca_file ? SSL_CTX_load_verify_locations(ws->ctx, ca_file, NULL) : SSL_CTX_set_default_verify_paths(ws->ctx)) != 1){
		web_socket_tls_err(ws, ca_file ? "reading the CA file" : "reading the system's CAs");
		goto fail;
	}
	SSL_CTX_set_verify(ws->ctx, SSL_VERIFY_PEER, NULL);
	ws->ssl = SSL_new(ws->ctx);
	if (!ws->ssl){ web_socket_tls_err(ws, "TLS"); goto fail; }
	// the cert must name host: as an IP if it parses as one, else as a DNS name, which also goes in SNI (RFC 6066 bars IPs there)
	if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ws->ssl), u->host) != 1){
		ERR_clear_error();
		if (SSL_set1_host(ws->ssl, u->host) != 1 || SSL_set_tlsext_host_name(ws->ssl, u->host) != 1){ web_socket_tls_err(ws, "TLS"); goto fail; }
	}
	SSL_set_fd(ws->ssl, ws->fd);
	errno = 0;
	if (SSL_connect(ws->ssl) != 1){ web_socket_tls_err(ws, "TLS handshake"); goto fail; }

	// Sec-WebSocket-Key: base64 of 16 random bytes
	unsigned char nonce[16], key[25];
	if (RAND_bytes(nonce, sizeof(nonce)) != 1){
		snprintf(ws->err, sizeof(ws->err), "no randomness for Sec-WebSocket-Key");
		goto fail;
	}
	EVP_EncodeBlock(key, nonce, sizeof(nonce)); // 24 chars + NUL

	int other_port = strcmp(u->port, "443") != 0; // Host: names the port unless it's https's
	char req[sizeof(u->path) + sizeof(u->host) + 256];
	int n = snprintf(req, sizeof(req),
		"GET %s HTTP/1.1\r\n"
		"Host: %s%s%s%s%s\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Key: %s\r\n"
		"Sec-WebSocket-Version: 13\r\n"
		"\r\n", u->path, u->ipv6 ? "[" : "", u->host, u->ipv6 ? "]" : "", other_port ? ":" : "", other_port ? u->port : "", (char*)key);
	errno = 0;
	int w = (n > 0 && n < (int)sizeof(req)) ? SSL_write(ws->ssl, req, n) : -1;
	OPENSSL_cleanse(req, sizeof(req)); // the path is the webhook's token
	if (w != n){ web_socket_tls_err(ws, "sending the upgrade request"); goto fail; }

	// read the response a byte at a time so we stop exactly at the blank line
	char resp[2048];
	int got = 0;
	for (;;){
		if (got == (int)sizeof(resp) - 1){
			snprintf(ws->err, sizeof(ws->err), "the upgrade response's headers are too big");
			goto fail;
		}
		errno = 0;
		if (SSL_read(ws->ssl, resp + got, 1) != 1){ web_socket_tls_err(ws, "reading the upgrade response"); goto fail; }
		got++;
		if (got >= 4 && memcmp(resp + got - 4, "\r\n\r\n", 4) == 0){ break; }
	}
	resp[got] = 0x00;
	if (strncmp(resp, "HTTP/1.1 101", 12) != 0){ // the SIEM's 404: no webhook has that token, or its transport isn't websocket
		int l = (int)strcspn(resp, "\r\n");
		snprintf(ws->err, sizeof(ws->err), "the server answered \"%.*s\"", l > 80 ? 80 : l, resp);
		goto fail;
	}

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
	if (!accept || strncmp(accept, (char*)expect, 28) != 0){
		snprintf(ws->err, sizeof(ws->err), "the server's Sec-WebSocket-Accept is missing or wrong");
		goto fail;
	}

	// from here SSL_read only runs once poll() says data came; a record that isn't data (a TLS 1.3 session ticket) must not make it wait for more
	SSL_clear_mode(ws->ssl, SSL_MODE_AUTO_RETRY);
	ws->open = 1;
	ws->rx_at = web_socket_now();
	return 0;
fail:
	web_socket_close(ws);
	return -1;
}

#endif // WEB_SOCKET_C
