/* ============================================================================
 * multi_thread.c  -  worker threads, one queue each               (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c after
 * parse_tls_sni.c (and any other handler file); don't compile it on its own.
 * Build with -pthread.
 *
 *     start_all_workers();                        // once, in main()
 *     set_current_packet(heap, n);                // capture loop, right after recvfrom
 *     post_packet(&workers[HTTPS_WORKER], l7);    // capture thread: any pointer into the packet, usually L7
 *
 * Each entry in workers[] is one thread with its own queue and its own handler.
 * post_packet() copies from the pointer it is given to the end of the current
 * packet (recvfrom reuses its buffer for the next one) and puts the copy in that
 * worker's queue. No length is passed: a pointer doesn't say how big the data
 * behind it is, so set_current_packet() records where the packet ends once, and
 * post_packet() measures from there. It never waits: if the queue is full, the
 * copy is dropped, so capture keeps up with the wire. Each worker takes its
 * packets off in the order they arrived and calls its handler on them.
 *
 * Memory: post_packet() mallocs one copy per packet, and every path frees it:
 *   - queue full: freed at once in post_packet()
 *   - queued: the worker frees it after the handler returns
 * So a handler must not free the data or keep the pointer after it returns:
 * copy out anything it needs to keep. Nothing is malloced for a packet with no
 * data after the pointer (a bare TCP ACK), or for a worker whose thread failed.
 *
 * To add a worker (DNS is stubbed out below as the example):
 *   1. write its handler:  static inline void name(unsigned char* data, long long len)
 *   2. add a name to the enum and a line to workers[]
 *   3. in ids.c, post the packets it wants:  post_packet(&workers[DNS_WORKER], l7);
 *
 * Inlining: the handlers are called through a function pointer and the thread
 * function is passed to pthread_create, so neither can be inlined; the compiler
 * keeps one copy of each. That costs a few nanoseconds per packet, small next to
 * the copy and the lock. post_packet() itself is inlined into the capture loop.
 * ========================================================================== */

#ifndef MULTI_THREAD_C
#define MULTI_THREAD_C

#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h> // malloc, free
#include <string.h> // memcpy, strerror
#include <stdio.h>  // printf

#define WORKER_QUEUE_SIZE 4096 // packets the capture loop can get ahead of one worker

typedef struct queued_packet {
	long long len;
	unsigned char data[]; // the bytes from post_packet()'s pointer to the end of the packet
} queued_packet;

typedef struct worker {
	const char* name;
	void (*handle)(unsigned char* data, long long len); // called once per packet, on this worker's thread. len = bytes in data: never read past it
	bool running;                                        // false if its thread failed to start: post_packet() skips it
	queued_packet* queue[WORKER_QUEUE_SIZE];
	int head, tail, count;
	pthread_mutex_t lock;
	pthread_cond_t not_empty;
} worker;

enum {
	HTTPS_WORKER,
	// DNS_WORKER,
	NUMBER_OF_WORKERS // keep last: counts the entries above
};

static worker workers[NUMBER_OF_WORKERS] = {
	[HTTPS_WORKER] = { .name = "https", .handle = track_tls_snis_and_clear_text_http_domains },
	// [DNS_WORKER]    = { .name = "dns",       .handle = print_dns_queries },
};

// The packet the capture loop is on right now. Only the capture thread touches
// these (set_current_packet() and post_packet() both run there), so no lock.
static unsigned char* current_packet_start;
static unsigned char* current_packet_end;

// capture thread: call once per packet, right after recvfrom, before any post_packet()
static inline void set_current_packet(unsigned char* frame, long long n){
	current_packet_start = frame;
	current_packet_end = frame + n;
	// IPv4: end at the IP total length. Frames under 60 bytes are padded with zeros,
	// which would otherwise look like L7 data (every bare TCP ACK has some).
	if (n >= 18 && frame[12] == 0x08 && frame[13] == 0x00){
		long long ip_end = 14 + ((frame[16] << 8) | frame[17]);
		if (ip_end < n){ current_packet_end = frame + ip_end; }
	}
}

// capture thread: copy from data to the end of the current packet and queue it for worker w
static inline void post_packet(worker* w, unsigned char* data){
	if (!w->running){ return; }
	if (data < current_packet_start || data >= current_packet_end){ return; } // no data after it (bare ACK), or a bad header length put it past the end
	long long len = current_packet_end - data;

	queued_packet* pkt = malloc(sizeof(queued_packet) + len);
	if (pkt == NULL){ return; }
	pkt->len = len;
	memcpy(pkt->data, data, len);

	pthread_mutex_lock(&w->lock);
	if (w->count == WORKER_QUEUE_SIZE){       // worker is behind: drop it
		pthread_mutex_unlock(&w->lock);
		free(pkt);                            // never queued, so free it here or it leaks
		return;
	}
	w->queue[w->tail] = pkt;
	w->tail = (w->tail + 1) % WORKER_QUEUE_SIZE;
	w->count++;
	pthread_cond_signal(&w->not_empty);       // wake the worker if it is asleep
	pthread_mutex_unlock(&w->lock);
}

// every worker thread runs this, each with its own worker struct as arg:
// sleep until a packet is queued, take the oldest, hand it to the handler, free it
static inline void* worker_thread(void* arg){
	worker* w = arg;
	for (;;){
		pthread_mutex_lock(&w->lock);
		while (w->count == 0){
			pthread_cond_wait(&w->not_empty, &w->lock);
		}
		queued_packet* pkt = w->queue[w->head];
		w->head = (w->head + 1) % WORKER_QUEUE_SIZE;
		w->count--;
		pthread_mutex_unlock(&w->lock);

		w->handle(pkt->data, pkt->len);
		free(pkt);                            // the worker owns every popped copy: always freed here
	}
	return NULL;
}

// call once, before the capture loop posts anything
static inline void start_all_workers(void){
	for (int i = 0; i < NUMBER_OF_WORKERS; i++){
		worker* w = &workers[i];
		pthread_mutex_init(&w->lock, NULL);
		pthread_cond_init(&w->not_empty, NULL);

		pthread_t thread;
		int err = pthread_create(&thread, NULL, worker_thread, w); // w becomes worker_thread's arg
		if (err != 0){                                              // returns the error, doesn't set errno
			printf("Could not start the %s worker thread: %s\n", w->name, strerror(err));
			continue;
		}
		w->running = true;
	}
}

#endif // MULTI_THREAD_C
