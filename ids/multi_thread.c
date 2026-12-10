/* ============================================================================
 * multi_thread.c  -  worker threads, one queue each               (written by Claude)
 *
 * Import file: every function is static inline. #include it in ids.c after
 * parse_tls_sni.c (and any other handler file); don't compile it on its own.
 * Build with -pthread.
 *
 *     start_all_workers();                                   // once, in main()
 *     post_packet(&workers[ENCRYPTED_WORKER], heap, n);      // capture loop, per packet
 *
 * Each entry in workers[] is one thread with its own queue and its own handler.
 * post_packet() copies the frame (recvfrom reuses its buffer for the next
 * packet) and puts the copy in that worker's queue. It never waits: if the queue
 * is full, the packet is dropped, so capture keeps up with the wire. Each worker
 * takes its packets off in the order they arrived and calls its handler on them.
 *
 * To add a worker (DNS is stubbed out below as the example):
 *   1. write its handler:  static inline void name(unsigned char* frame, long long len)
 *   2. add a name to the enum and a line to workers[]
 *   3. in ids.c, post the packets it wants:  post_packet(&workers[DNS_WORKER], heap, n);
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
	unsigned char data[]; // the whole frame, Ethernet header first
} queued_packet;

typedef struct worker {
	const char* name;
	void (*handle)(unsigned char* frame, long long len); // called once per packet, on this worker's thread
	bool running;                                        // false if its thread failed to start: post_packet() skips it
	queued_packet* queue[WORKER_QUEUE_SIZE];
	int head, tail, count;
	pthread_mutex_t lock;
	pthread_cond_t not_empty;
} worker;

enum {
	ENCRYPTED_WORKER,
	// DNS_WORKER,
	NUMBER_OF_WORKERS // keep last: counts the entries above
};

static worker workers[NUMBER_OF_WORKERS] = {
	[ENCRYPTED_WORKER] = { .name = "encrypted", .handle = print_tls_sni },
	// [DNS_WORKER]    = { .name = "dns",       .handle = print_dns_queries },
};

// capture thread: copy the frame and queue it for worker w
static inline void post_packet(worker* w, unsigned char* frame, long long len){
	if (!w->running){ return; }
	queued_packet* pkt = malloc(sizeof(queued_packet) + len);
	if (pkt == NULL){ return; }
	pkt->len = len;
	memcpy(pkt->data, frame, len);

	pthread_mutex_lock(&w->lock);
	if (w->count == WORKER_QUEUE_SIZE){       // worker is behind: drop it
		pthread_mutex_unlock(&w->lock);
		free(pkt);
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
		free(pkt);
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
