/* ============================================================================
 * web_socket_reconnect.c  -  brings a dead WebSocket back without blocking its sender   (written by Claude)
 *
 * Import file: every function is static inline. #include it after web_socket.c
 * and before tcp_track.c (which sends with it); don't compile it on its own.
 * Build with -pthread.
 *
 *     connect_to_ids_websocket(ws);                     // once, as before
 *     web_socket_send_or_reconnect(ws, json, json_len); // instead of web_socket_send(). 0, or -1: this message is lost
 *
 * When a send fails, web_socket_reconnect() closes ws and starts a thread that
 * retries until the server answers. Until then every send returns -1 at once: the
 * capture thread is a sender, and while it waits on a connect() nothing reads packets.
 *
 * Who owns ws is in ws->open:
 *     1                        up: the thread that sends on it
 *     WEB_SOCKET_RECONNECTING  the reconnect thread: nothing else may touch ws
 *     0                        down and nobody is on it: the next send starts a reconnect
 *
 * Messages sent while it's down are not kept. A server that closes the connection is
 * noticed before the next send. If it just goes silent (power, a firewall, a network
 * blip), sends keep filling the socket's buffer, and TCP delivers them if it's back in
 * time. It's given up on, and what was in the buffer lost, after WEB_SOCKET_DEAD_SECONDS,
 * or sooner if the buffer fills: that one send blocks for WEB_SOCKET_TIMEOUT_SECONDS.
 * Testing: make test-loss LOSS_ARGS="--only server_restart_50k"
 * ========================================================================== */

#ifndef WEB_SOCKET_RECONNECT_C
#define WEB_SOCKET_RECONNECT_C

#include <pthread.h>
#include <poll.h>
#include <stdio.h>      // printf
#include <string.h>     // strerror
#include <sys/socket.h> // shutdown

#ifndef POLLRDHUP
#define POLLRDHUP 0x2000 // the peer closed its side. poll.h only defines it with _GNU_SOURCE
#endif
#define WEB_SOCKET_RECONNECTING (-1)

static inline void* web_socket_reconnect_thread(void* arg){
	web_socket* ws = arg;
	web_socket fresh;
	connect_to_ids_websocket(&fresh); // tries about once a second until it gets through
	ws->fd = fresh.fd;
	ws->ctx = fresh.ctx;
	ws->ssl = fresh.ssl;
	ws->uri = fresh.uri;
	printf("web_socket: reconnected to %s\n", (char*)fresh.uri);
	__atomic_store_n(&ws->open, 1, __ATOMIC_RELEASE); // last: from here ws is the sender's again
	return NULL;
}

// Only the thread that sends on ws may call this. Returns at once; ws->open turns 1 when it's back
static inline void web_socket_reconnect(web_socket* ws){
	if (__atomic_load_n(&ws->open, __ATOMIC_ACQUIRE) == WEB_SOCKET_RECONNECTING){ return; } // already on it
	printf("web_socket: connection lost, reconnecting\n");
	if (ws->fd >= 0){ shutdown(ws->fd, SHUT_RDWR); } // so nothing in web_socket_close() can wait on a server that stopped reading
	ws->open = 0;                                     // the connection is gone: no close frame
	web_socket_close(ws);

	ws->open = WEB_SOCKET_RECONNECTING; // before the thread exists, so it can't be overwriting its 1
	pthread_t thread;
	int err = pthread_create(&thread, NULL, web_socket_reconnect_thread, ws);
	if (err != 0){
		printf("Could not start the reconnect thread: %s\n", strerror(err));
		ws->open = 0; // the next send tries again
		return;
	}
	pthread_detach(thread);
}

// web_socket_send(), but a dead connection starts a reconnect. 0, or -1: not sent
static inline int web_socket_send_or_reconnect(web_socket* ws, unsigned char* json, size_t json_len){
	int open = __atomic_load_n(&ws->open, __ATOMIC_ACQUIRE);
	if (open == WEB_SOCKET_RECONNECTING){ return -1; }
	if (open){
		// the first write after the server hangs up still succeeds, and the message is lost without an error: look first
		struct pollfd p = { .fd = ws->fd, .events = POLLRDHUP };
		poll(&p, 1, 0);
		if (!(p.revents & (POLLRDHUP | POLLHUP | POLLERR)) && web_socket_send(ws, json, json_len) == 0){ return 0; }
	}
	web_socket_reconnect(ws);
	return -1;
}

#endif // WEB_SOCKET_RECONNECT_C
