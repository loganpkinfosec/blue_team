// ids_speedtest.c
// Speed test for the IDS matcher: the per-rule scan used in ids.c vs Aho-Corasick.
// Both run over the same randomly generated Ethernet/IPv4/TCP frames, and their
// results are compared so a speedup never comes from missing a match.
//
// Rules come from yararules.txt and are turned into bytes exactly like rulesrv.py does:
//   {C7 41 ?? 41}  -> hex bytes, "??" becomes 0x3F
//   "abc\\x41"     -> Python bytes-literal escapes
// and, as in ids.c, a 0x3F byte in a rule matches any byte.
//
// Aho-Corasick cannot do wildcards, so (like YARA) each rule's longest run of
// literal bytes (its "atom") goes into the automaton, and every atom hit is
// confirmed with the full rule_matches_here() check from ids.c.
//
// Build: gcc -O2 -std=gnu11 -Wall -Wextra -o ids_speedtest ids_speedtest.c
// Run:   ./ids_speedtest [-n packets] [-s seed] [-p plant_percent] [-f rules_file] [-a] [-v]
//          -n  packets to generate (default 1000)
//          -s  random seed (default 1)
//          -p  percent of packets that get a real rule planted in them (default 1)
//          -f  rules file (default yararules.txt)
//          -a  Aho-Corasick only: skip the slow per-rule scan (for big packet counts)
//          -v  also print a hash of the loaded rule bytes

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#define MAX_LEN_OF_RULESET 1024          // same limit as ids.c and rulesrv.py
#define MAX_NUMBER_OF_RULES 100000       // same limit as ids.c
#define QUESTION_MARK_HEX 0x3F
#define MAX_TCP_PAYLOAD 1460             // 1500 MTU - 20 IP - 20 TCP
#define HDRS_LEN (14 + 20 + 20)          // Ethernet + IPv4 + TCP, no options
#define FRAME_SLOT (HDRS_LEN + MAX_TCP_PAYLOAD)

typedef struct {
	unsigned char* pointer;
	short len;
} rule_entry; // same as ids.c

static rule_entry rules[MAX_NUMBER_OF_RULES];
static int nrules;

static double now(void){
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static uint64_t rng = 1;
static uint64_t rnd(void){ // xorshift64*
	rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
	return rng * 0x2545F4914F6CDD1DULL;
}

// ---------------------------------------------------------------- rule loading

static int hex_nibble(int c){
	if (c >= '0' && c <= '9'){ return c - '0'; }
	if (c >= 'A' && c <= 'F'){ return c - 'A' + 10; }
	if (c >= 'a' && c <= 'f'){ return c - 'a' + 10; }
	return -1;
}

// "{C7 41 ?? 41}" body -> bytes. Same steps as rulesrv.py: drop whitespace, "??" -> "3F", hex pairs.
static int parse_hex(const char* s, const char* e, unsigned char* out, char* scratch){
	int t = 0, n = 0;
	for (; s < e; s++){ if (!isspace((unsigned char)*s)){ scratch[t++] = *s; } }
	for (int i = 0; i + 1 < t; i++){
		if (scratch[i] == '?' && scratch[i + 1] == '?'){ scratch[i] = '3'; scratch[i + 1] = 'F'; i++; }
	}
	if (t % 2){ return -1; }
	for (int i = 0; i < t; i += 2){
		int hi = hex_nibble(scratch[i]), lo = hex_nibble(scratch[i + 1]);
		if (hi < 0 || lo < 0){ return -1; }
		out[n++] = (unsigned char)((hi << 4) | lo);
	}
	return n;
}

// Body of a quoted rule -> bytes, decoding escapes the way Python's literal_eval(b"...") does.
static int parse_str(const char* s, const char* e, unsigned char* out){
	int n = 0;
	while (s < e){
		unsigned char c = (unsigned char)*s++;
		if (c >= 0x80){ return -1; }             // bytes literals must be ASCII
		if (c != '\\'){ out[n++] = c; continue; }
		if (s >= e){ return -1; }
		c = (unsigned char)*s++;
		switch (c){
			case '\\': case '\'': case '"': out[n++] = c; break;
			case 'a': out[n++] = 7; break;
			case 'b': out[n++] = 8; break;
			case 'f': out[n++] = 12; break;
			case 'n': out[n++] = 10; break;
			case 'r': out[n++] = 13; break;
			case 't': out[n++] = 9; break;
			case 'v': out[n++] = 11; break;
			case 'x': {
				if (e - s < 2){ return -1; }
				int hi = hex_nibble(s[0]), lo = hex_nibble(s[1]);
				if (hi < 0 || lo < 0){ return -1; }
				out[n++] = (unsigned char)((hi << 4) | lo);
				s += 2;
				break;
			}
			default:
				if (c >= '0' && c <= '7'){         // octal, up to 3 digits
					int v = c - '0';
					for (int k = 0; k < 2 && s < e && *s >= '0' && *s <= '7'; k++){ v = v * 8 + (*s++ - '0'); }
					if (v > 255){ return -1; }
					out[n++] = (unsigned char)v;
				} else {                           // unknown escape: Python keeps the backslash
					out[n++] = '\\';
					out[n++] = c;
				}
		}
	}
	return n;
}

static void load_rules(const char* path, int* rejected, int* too_long, long* total_bytes){
	FILE* f = fopen(path, "rb");
	if (!f){ perror(path); exit(1); }
	fseek(f, 0, SEEK_END);
	long size = ftell(f);
	rewind(f);
	char* txt = malloc(size + 1);
	unsigned char* store = malloc(size + 1);   // decoded rules are never longer than their source text
	unsigned char* buf = malloc(size + 1);
	char* scratch = malloc(size + 1);
	if (!txt || !store || !buf || !scratch || fread(txt, 1, size, f) != (size_t)size){ fprintf(stderr, "read failed\n"); exit(1); }
	fclose(f);
	txt[size] = 0;

	*rejected = *too_long = 0;
	*total_bytes = 0;
	long used = 0;
	char* line = txt;
	char* all_end = txt + size;
	while (line < all_end){
		char* nl = memchr(line, '\n', all_end - line);
		char* le = nl ? nl : all_end;
		char* next = nl ? nl + 1 : all_end;
		if (le > line && le[-1] == '\r'){ le--; }

		char* s = line;
		while (s < le && isspace((unsigned char)*s)){ s++; }
		if (s == le || (le - s >= 2 && s[0] == '/' && s[1] == '/')){ line = next; continue; } // blank or comment

		int n = -1;
		char* eq = memchr(line, '=', le - line);
		if (eq){
			char* v = eq + 1;
			while (v < le && isspace((unsigned char)*v)){ v++; }
			if (v < le && *v == '{'){
				char* close = memchr(v, '}', le - v);
				if (close){ n = parse_hex(v + 1, close, buf, scratch); }
			} else if (v < le && *v == '"'){
				char* q = v + 1;
				while (q < le && *q != '"'){ q += (*q == '\\') ? 2 : 1; }   // a \" does not end the string
				if (q < le){ n = parse_str(v + 1, q, buf); }
			}
		}

		if (n <= 0){ (*rejected)++; }
		else if (n >= MAX_LEN_OF_RULESET){ (*too_long)++; }   // rulesrv.py does not serve these
		else if (nrules >= MAX_NUMBER_OF_RULES){ (*rejected)++; }
		else {
			memcpy(store + used, buf, n);
			rules[nrules].pointer = store + used;
			rules[nrules].len = (short)n;
			nrules++;
			used += n;
		}
		line = next;
	}
	*total_bytes = used;
	free(txt); free(buf); free(scratch);
}

// ---------------------------------------------------------------- packets

typedef struct {
	unsigned char* frame;
	long long len;
} packet;

// Random Ethernet/IPv4/TCP frames: payload length 0..1460, half random binary, half printable
// text, and plant_pct% of them carry a real rule (wildcard bytes filled with random bytes).
static long long make_packets(packet* pk, int n, int plant_pct, unsigned char* mem, int* planted){
	long long payload_total = 0;
	*planted = 0;
	for (int i = 0; i < n; i++){
		unsigned char* f = mem + (long long)i * FRAME_SLOT;
		int plen = rnd() % (MAX_TCP_PAYLOAD + 1);
		int text = rnd() & 1;
		rule_entry* r = NULL;
		if ((int)(rnd() % 100) < plant_pct){
			r = &rules[rnd() % nrules];
			if (r->len > MAX_TCP_PAYLOAD){ r = NULL; }
			else if (plen < r->len){ plen = r->len; }
		}

		memset(f, 0, HDRS_LEN);
		struct ethhdr* eth = (struct ethhdr*)f;
		for (int b = 0; b < ETH_ALEN; b++){ eth->h_dest[b] = rnd(); eth->h_source[b] = rnd(); }
		eth->h_proto = htons(ETH_P_IP);

		struct iphdr* ip = (struct iphdr*)(f + 14);
		ip->version = 4;
		ip->ihl = 5;
		ip->ttl = 64;
		ip->protocol = IPPROTO_TCP;
		ip->tot_len = htons(20 + 20 + plen);
		ip->saddr = (uint32_t)rnd();
		ip->daddr = (uint32_t)rnd();

		struct tcphdr* tcp = (struct tcphdr*)(f + 34);
		tcp->source = (uint16_t)rnd();
		tcp->dest = (uint16_t)rnd();
		tcp->seq = (uint32_t)rnd();
		tcp->doff = 5;
		tcp->ack = 1;
		tcp->psh = plen > 0;

		unsigned char* pl = f + HDRS_LEN;
		for (int b = 0; b < plen; b++){ pl[b] = text ? (unsigned char)(0x20 + rnd() % 95) : (unsigned char)rnd(); }
		if (r){
			int off = rnd() % (plen - r->len + 1);
			for (int b = 0; b < r->len; b++){
				pl[off + b] = r->pointer[b] == QUESTION_MARK_HEX ? (unsigned char)rnd() : r->pointer[b];
			}
			(*planted)++;
		}
		pk[i].frame = f;
		pk[i].len = HDRS_LEN + plen;
		payload_total += plen;
	}
	return payload_total;
}

// The header checks parse_rulesets() in ids.c does before scanning. Returns the TCP payload length (0 = skip).
static long long tcp_payload(unsigned char* frame, long long n, unsigned char** start){
	if (n < (long long)(sizeof(struct ethhdr) + sizeof(struct iphdr))){ return 0; }
	struct ethhdr* eth = (struct ethhdr*)frame;
	if (ntohs(eth->h_proto) != ETH_P_IP){ return 0; }
	short l2_len = sizeof(struct ethhdr);
	struct iphdr* l3 = (struct iphdr*)(frame + l2_len);
	short l3_len = (short)(l3->ihl * 4);
	if (l3_len < 20 || l2_len + l3_len > n){ return 0; }
	if (l3->protocol != IPPROTO_TCP){ return 0; }
	if (l2_len + l3_len + (long long)sizeof(struct tcphdr) > n){ return 0; }
	struct tcphdr* l4 = (struct tcphdr*)(frame + l2_len + l3_len);
	short l4_len = l4->doff * 4;
	if (l4_len < 20){ return 0; }
	*start = frame + l2_len + l3_len + l4_len;
	long long len = (long long)ntohs(l3->tot_len) - (l3_len + l4_len);
	long long in_buffer = n - (l2_len + l3_len + l4_len);
	if (len > in_buffer){ len = in_buffer; }
	return len > 0 ? len : 0;
}

// ---------------------------------------------------------------- results

typedef struct { int pkt, rule; } hit;
typedef struct { hit* v; long n, cap; } hitlist;

static void add_hit(hitlist* h, int p, int r){
	if (h->n == h->cap){
		h->cap = h->cap ? h->cap * 2 : 1024;
		h->v = realloc(h->v, h->cap * sizeof(hit));
		if (!h->v){ fprintf(stderr, "out of memory\n"); exit(1); }
	}
	h->v[h->n++] = (hit){p, r};
}

static int cmp_hit(const void* a, const void* b){
	const hit* x = a; const hit* y = b;
	if (x->pkt != y->pkt){ return x->pkt < y->pkt ? -1 : 1; }
	return (x->rule > y->rule) - (x->rule < y->rule);
}

// ---------------------------------------------------------------- engine 1: ids.c's scan

// copied from ids.c: 1 if `rule` matches `data` at this exact spot ('?' in a rule matches any byte)
static int rule_matches_here(unsigned char* data, unsigned char* rule, short rule_len){
	for (int b = 0x00; b < rule_len; b++){
		if (rule[b] != QUESTION_MARK_HEX && data[b] != rule[b]){
			return 0;
		}
	}
	return 1;
}

// The loop from parse_rulesets(): every rule, slid across every offset.
// ids.c jumps to the next packet after its first alert; here each rule is reported
// once per packet, so both engines are asked the same question.
static void scan_per_rule(packet* pk, int npk, hitlist* out){
	for (int p = 0; p < npk; p++){
		unsigned char* data;
		long long plen = tcp_payload(pk[p].frame, pk[p].len, &data);
		if (plen <= 0){ continue; }
		for (int r = 0; r < nrules; r++){
			short len = rules[r].len;
			if (len <= 0 || len > plen){ continue; }
			for (long long off = 0; off <= plen - len; off++){
				if (rule_matches_here(data + off, rules[r].pointer, len)){
					add_hit(out, p, r);
					break;
				}
			}
		}
	}
}

// ---------------------------------------------------------------- engine 2: Aho-Corasick

typedef struct {
	int fchild;       // first child state, -1 if none
	int nsib;         // next sibling state, -1 if none
	int fail;         // failure link
	int dict;         // nearest state on the failure chain where an atom ends, 0 if none
	int out;          // first rule whose atom ends here, -1 if none (more via out_next[])
	int dense;        // index into dtab if this state has a full 256-entry table, else -1
	unsigned char ch; // byte on the edge into this state
} ac_state;

static ac_state* S;
static int nstates;
static int (*dtab)[256];
static int ndense;
static int *atom_off, *atom_len, *out_next;
static int *wild, nwild;   // rules with no literal byte at all: they match any payload long enough

static inline int ac_child(int s, int c){
	if (S[s].dense >= 0){ return dtab[S[s].dense][c]; }
	for (int u = S[s].fchild; u >= 0; u = S[u].nsib){ if (S[u].ch == c){ return u; } }
	return -1;
}

static void ac_build(void){
	atom_off = malloc(nrules * sizeof(int));
	atom_len = malloc(nrules * sizeof(int));
	out_next = malloc(nrules * sizeof(int));
	wild = malloc(nrules * sizeof(int));
	long total = 1;
	int maxlen = 0;
	for (int r = 0; r < nrules; r++){          // atom = longest run without a 0x3F wildcard
		int best = 0, best_off = 0, run = 0;
		for (int b = 0; b < rules[r].len; b++){
			run = rules[r].pointer[b] != QUESTION_MARK_HEX ? run + 1 : 0;
			if (run > best){ best = run; best_off = b - run + 1; }
		}
		atom_off[r] = best_off;
		atom_len[r] = best;
		total += best;
		if (best > maxlen){ maxlen = best; }
		if (best == 0){ wild[nwild++] = r; }
	}

	S = malloc(total * sizeof(ac_state));
	int* cur = calloc(nrules, sizeof(int));
	int* nkids = calloc(total, sizeof(int));
	S[0] = (ac_state){-1, -1, 0, 0, -1, -1, 0};
	nstates = 1;
	// Insert one depth at a time across all atoms, so states are numbered in BFS order.
	// The shallow states, which nearly every input byte touches, end up packed together in cache.
	for (int d = 0; d < maxlen; d++){
		for (int r = 0; r < nrules; r++){
			if (atom_len[r] <= d){ continue; }
			int s = cur[r], c = rules[r].pointer[atom_off[r] + d], u = -1;
			for (int v = S[s].fchild; v >= 0; v = S[v].nsib){ if (S[v].ch == c){ u = v; break; } }
			if (u < 0){
				u = nstates++;
				S[u] = (ac_state){-1, S[s].fchild, 0, 0, -1, -1, (unsigned char)c};
				S[s].fchild = u;
				nkids[s]++;
			}
			cur[r] = u;
		}
	}
	for (int r = 0; r < nrules; r++){
		if (atom_len[r] > 0){ out_next[r] = S[cur[r]].out; S[cur[r]].out = r; }
	}

	// full 256-entry tables only for wide states; a full table for every state would cost ~1 KB each
	for (int s = 0; s < nstates; s++){ if (s == 0 || nkids[s] > 4){ ndense++; } }
	dtab = malloc(ndense * sizeof(*dtab));
	ndense = 0;
	for (int s = 0; s < nstates; s++){
		if (s == 0 || nkids[s] > 4){
			int d = ndense++;
			for (int c = 0; c < 256; c++){ dtab[d][c] = -1; }
			for (int u = S[s].fchild; u >= 0; u = S[u].nsib){ dtab[d][S[u].ch] = u; }
			S[s].dense = d;
		}
	}
	for (int c = 0; c < 256; c++){ if (dtab[0][c] < 0){ dtab[0][c] = 0; } } // the root never fails

	// failure links: states are in BFS order, so a parent is always done before its children
	for (int s = 0; s < nstates; s++){
		for (int u = S[s].fchild; u >= 0; u = S[u].nsib){
			if (s == 0){ S[u].fail = 0; continue; }
			int f = S[s].fail, g;
			while ((g = ac_child(f, S[u].ch)) < 0){ f = S[f].fail; }
			S[u].fail = g;
		}
	}
	for (int s = 1; s < nstates; s++){
		int f = S[s].fail;
		S[s].dict = S[f].out >= 0 ? f : S[f].dict;
	}
	free(cur);
	free(nkids);
}

static void scan_aho_corasick(packet* pk, int npk, hitlist* out, int* stamp){
	for (int p = 0; p < npk; p++){
		unsigned char* data;
		long long plen = tcp_payload(pk[p].frame, pk[p].len, &data);
		if (plen <= 0){ continue; }
		for (int w = 0; w < nwild; w++){ if (rules[wild[w]].len <= plen){ add_hit(out, p, wild[w]); } }

		int s = 0;
		for (long long i = 0; i < plen; i++){
			int g;
			while ((g = ac_child(s, data[i])) < 0){ s = S[s].fail; }
			s = g;
			for (int t = S[s].out >= 0 ? s : S[s].dict; t; t = S[t].dict){       // every atom ending here
				for (int r = S[t].out; r >= 0; r = out_next[r]){
					long long start = i + 1 - atom_len[r] - atom_off[r];   // where the whole rule would start
					short len = rules[r].len;
					if (start < 0 || start + len > plen || stamp[r] == p){ continue; }
					if (rule_matches_here(data + start, rules[r].pointer, len)){
						stamp[r] = p;                                     // once per rule per packet
						add_hit(out, p, r);
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------- main

int main(int argc, char** argv){
	int npk = 1000, plant_pct = 1, ac_only = 0, verbose = 0;
	const char* path = "yararules.txt";
	int opt;
	while ((opt = getopt(argc, argv, "n:s:p:f:av")) != -1){
		switch (opt){
			case 'n': npk = atoi(optarg); break;
			case 's': rng = strtoull(optarg, NULL, 10) | 1; break;
			case 'p': plant_pct = atoi(optarg); break;
			case 'f': path = optarg; break;
			case 'a': ac_only = 1; break;
			case 'v': verbose = 1; break;
			default:
				fprintf(stderr, "usage: %s [-n packets] [-s seed] [-p plant_percent] [-f rules_file] [-a] [-v]\n", argv[0]);
				return 1;
		}
	}
	if (npk <= 0){ fprintf(stderr, "-n must be > 0\n"); return 1; }

	int rejected, too_long;
	long rule_bytes;
	load_rules(path, &rejected, &too_long, &rule_bytes);
	if (nrules == 0){ fprintf(stderr, "no rules loaded from %s\n", path); return 1; }
	printf("rules    : %d loaded from %s (%ld bytes), %d unparseable, %d too long\n",
	       nrules, path, rule_bytes, rejected, too_long);
	if (verbose){
		uint64_t h = 0xcbf29ce484222325ULL;   // FNV-1a over (len as 2 LE bytes + bytes) per rule
		for (int r = 0; r < nrules; r++){
			unsigned char l2[2] = {(unsigned char)(rules[r].len & 0xFF), (unsigned char)(rules[r].len >> 8)};
			for (int b = 0; b < 2; b++){ h ^= l2[b]; h *= 0x100000001b3ULL; }
			for (int b = 0; b < rules[r].len; b++){ h ^= rules[r].pointer[b]; h *= 0x100000001b3ULL; }
		}
		printf("           rule bytes fnv64 %016llx\n", (unsigned long long)h);
	}

	unsigned char* mem = malloc((long long)npk * FRAME_SLOT);
	packet* pk = malloc(npk * sizeof(packet));
	if (!mem || !pk){ fprintf(stderr, "out of memory for %d packets\n", npk); return 1; }
	int planted;
	long long payload = make_packets(pk, npk, plant_pct, mem, &planted);
	printf("packets  : %d random Ethernet/IPv4/TCP frames, %.2f MB of payload (avg %lld B), %d with a planted rule\n\n",
	       npk, payload / 1e6, payload / npk, planted);

	double t0 = now();
	ac_build();
	double build = now() - t0;
	int short_atoms = 0;
	for (int r = 0; r < nrules; r++){ if (atom_len[r] < 4){ short_atoms++; } }

	// Aho-Corasick: repeat until at least 1 s has passed so the timing is stable
	int* stamp = malloc(nrules * sizeof(int));
	hitlist ac = {0};
	int reps = 0;
	double ac_total = 0;
	do {
		for (int r = 0; r < nrules; r++){ stamp[r] = -1; }
		ac.n = 0;
		double a = now();
		scan_aho_corasick(pk, npk, &ac, stamp);
		ac_total += now() - a;
		reps++;
	} while (ac_total < 1.0);
	double ac_time = ac_total / reps;

	printf("Aho-Corasick    : %9.4f s  %10.0f pkt/s  %8.2f MB/s  %ld matches   (avg of %d runs)\n",
	       ac_time, npk / ac_time, payload / ac_time / 1e6, ac.n, reps);
	printf("                  build %.3f s once per rule refresh: %d states, %d wide, ~%.0f MB, %d rules with atoms < 4 bytes\n",
	       build, nstates, ndense, (nstates * (double)sizeof(ac_state) + ndense * 1024.0) / 1e6, short_atoms);
	if (ac_only){ return 0; }

	hitlist naive = {0};
	fflush(stdout);
	double n0 = now();
	scan_per_rule(pk, npk, &naive);
	double naive_time = now() - n0;
	printf("ids.c per-rule  : %9.4f s  %10.0f pkt/s  %8.2f MB/s  %ld matches\n\n",
	       naive_time, npk / naive_time, payload / naive_time / 1e6, naive.n);

	qsort(ac.v, ac.n, sizeof(hit), cmp_hit);   // ids.c order is packet then rule; put AC hits in that order too
	int same = ac.n == naive.n;
	for (long i = 0; same && i < ac.n; i++){
		if (ac.v[i].pkt != naive.v[i].pkt || ac.v[i].rule != naive.v[i].rule){
			same = 0;
			printf("first difference at hit %ld: AC (pkt %d, rule %d) vs per-rule (pkt %d, rule %d)\n",
			       i, ac.v[i].pkt, ac.v[i].rule, naive.v[i].pkt, naive.v[i].rule);
		}
	}
	printf("same matches    : %s\n", same ? "yes" : "NO");
	printf("speedup         : %.0fx  (%.3f%% less time)\n", naive_time / ac_time, 100.0 * (1 - ac_time / naive_time));
	printf("per packet      : %.1f us per-rule vs %.2f us Aho-Corasick; ids.c's 10,000-packet round: %.0f s vs %.3f s\n",
	       naive_time / npk * 1e6, ac_time / npk * 1e6, naive_time / npk * 10000, ac_time / npk * 10000);
	return same ? 0 : 2;
}
