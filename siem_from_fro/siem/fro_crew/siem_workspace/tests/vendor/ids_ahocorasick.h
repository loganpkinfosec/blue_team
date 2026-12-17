/* ============================================================================
 * ids_ahocorasick.h  -  Aho-Corasick engine for ids.c          (written by Claude)
 *
 * Header-only: every function is static inline, so there is no .c to compile or
 * link. Just #include it.
 *
 * It needs four things from the file that includes it, defined BEFORE the #include:
 *     rule_entry             struct with at least { unsigned char* pointer; short len; }
 *     QUESTION_MARK_HEX      the wildcard byte, 0x3F
 *     rule_matches_here()    checks a whole rule at one spot ('?' matches any byte)
 *     rule_children_match()  1 if every child of a rule is somewhere in the payload
 * In ids.c that means: include it after rule_children_match().
 *
 * Use:
 *     static ac_automaton ac;                     // one per ruleset
 *     ac_build(&ac, rules, number_of_rules);      // after every fetch; frees the old one first
 *     int r = ac_scan(&ac, payload, payload_len); // lowest-numbered matching rule, or -1
 *     ac_free(&ac);                               // when you are done with it
 *
 * One array S[] holds every state. A state's children are a linked list:
 *     S[s].fchild -> S[kid].nsib -> S[kid].nsib -> ... -> -1
 * Each rule puts one "atom" in the trie: its longest run of bytes with no 0x3F
 * wildcard. An atom hit is only a candidate; rule_matches_here() then checks the
 * whole rule (wildcards and all) at the spot where it would have to start, and
 * rule_children_match() checks that rule's children anywhere in the payload.
 * Same design as engine 2 in ids_speedtest.c.
 * ========================================================================== */

#ifndef IDS_AHOCORASICK_H
#define IDS_AHOCORASICK_H

#include <stdlib.h> // malloc, calloc, free
#include <string.h> // memset

#ifndef QUESTION_MARK_HEX
#error "define QUESTION_MARK_HEX, rule_entry, rule_matches_here() and rule_children_match() before including ids_ahocorasick.h"
#endif

#define AC_DENSE_KIDS 4 // a state with more children than this also gets a 256-entry table

typedef struct {
	int fchild;       // first child state, -1 if none
	int nsib;         // next sibling state (same parent), -1 if none
	int fail;         // failure link: the state for the longest proper suffix of this path
	int dict;         // nearest state down the failure chain where an atom ends, 0 if none
	int out;          // first rule whose atom ends here, -1 if none (the rest via out_next[])
	int dense;        // row in dtab if this state has a full 256-entry table, else -1
	unsigned char ch; // byte on the edge into this state
} ac_state;

typedef struct {
	ac_state* S;       // the single array of states; S[0] is the root
	int nstates;
	int (*dtab)[256];  // full child tables, only for the root and wide states
	int ndense;
	rule_entry* rules; // the rule table this was built from (main's rules[])
	int nrules;
	int* atom_off;     // per rule: where its atom starts inside the rule
	int* atom_len;     // per rule: atom length, 0 = no atom
	int* out_next;     // per rule: next rule in the same state's output list, -1 = end
	int* wild;         // rules that are all wildcards: they match any payload at least as long
	int nwild;
} ac_automaton;

// ---------------------------------------------------------------- free / reset

// release everything and zero the struct, so ac_build() can run again on every rule refresh
static inline void ac_free(ac_automaton* ac){
	free(ac->S);
	free(ac->dtab);
	free(ac->atom_off);
	free(ac->atom_len);
	free(ac->out_next);
	free(ac->wild);
	memset(ac, 0x00, sizeof(*ac));
}

// ---------------------------------------------------------------- one state

// child of s on byte c, or -1. Uses s's dtab row if it has one, else walks the sibling list.
static inline int ac_child(ac_automaton* ac, int s, unsigned char c){
	if (ac->S[s].dense >= 0){ return ac->dtab[ac->S[s].dense][c]; }
	for (int u = ac->S[s].fchild; u >= 0; u = ac->S[u].nsib){
		if (ac->S[u].ch == c){ return u; }
	}
	return -1;
}

// append a new state to S[] and prepend it to parent's child list
static inline int ac_add_child(ac_automaton* ac, int parent, unsigned char c){
	int u = ac->nstates++;
	ac->S[u] = (ac_state){ .fchild = -1, .nsib = ac->S[parent].fchild, .fail = 0, .dict = 0, .out = -1, .dense = -1, .ch = c };
	ac->S[parent].fchild = u;
	return u;
}

// follow the edge s --c--> if it exists, otherwise create it
static inline int ac_child_or_add(ac_automaton* ac, int s, unsigned char c){
	int u = ac_child(ac, s, c);
	return u >= 0 ? u : ac_add_child(ac, s, c);
}

// push rule r onto the output list of state s
static inline void ac_add_output(ac_automaton* ac, int s, int r){
	ac->out_next[r] = ac->S[s].out;
	ac->S[s].out = r;
}

// how many children are in s's sibling list
static inline int ac_count_children(ac_automaton* ac, int s){
	int n = 0;
	for (int u = ac->S[s].fchild; u >= 0; u = ac->S[u].nsib){ n++; }
	return n;
}

// the root always gets a full table; other states only when they are wide
static inline int ac_wants_dense(ac_automaton* ac, int s){
	return s == 0 || ac_count_children(ac, s) > AC_DENSE_KIDS;
}

// give state s its own 256-entry row in dtab, filled from its child list
static inline void ac_make_dense(ac_automaton* ac, int s){
	int d = ac->ndense++;
	for (int c = 0; c < 256; c++){ ac->dtab[d][c] = -1; }
	for (int u = ac->S[s].fchild; u >= 0; u = ac->S[u].nsib){ ac->dtab[d][ac->S[u].ch] = u; }
	ac->S[s].dense = d;
}

// failure link of child u: walk the parent's failure chain until a state has a child on
// u's byte. The root's row never holds -1, so the walk always stops by the root.
static inline void ac_set_fail(ac_automaton* ac, int parent, int u){
	if (parent == 0){ ac->S[u].fail = 0; return; } // depth 1: the only shorter suffix is empty
	int f = ac->S[parent].fail, g;
	while ((g = ac_child(ac, f, ac->S[u].ch)) < 0){ f = ac->S[f].fail; }
	ac->S[u].fail = g;
}

// dict = the nearest state down the failure chain where some atom ends (0 = none)
static inline void ac_set_dict(ac_automaton* ac, int s){
	int f = ac->S[s].fail;
	ac->S[s].dict = ac->S[f].out >= 0 ? f : ac->S[f].dict;
}

// ---------------------------------------------------------------- one rule

// longest run of non-0x3F bytes in the rule: returns its length and sets *off to where it starts
static inline int ac_find_atom(unsigned char* rule, short rule_len, int* off){
	int best = 0, run = 0;
	*off = 0;
	for (int b = 0; b < rule_len; b++){
		run = rule[b] != QUESTION_MARK_HEX ? run + 1 : 0;
		if (run > best){ best = run; *off = b - run + 1; } // a tie keeps the first run
	}
	return best;
}

// ---------------------------------------------------------------- build passes

// pass 1: pick every rule's atom. Returns the most states the trie can need (1 + all atom bytes).
static inline long long ac_pick_atoms(ac_automaton* ac, int* maxlen){
	long long total = 1; // the root
	*maxlen = 0;
	for (int r = 0; r < ac->nrules; r++){
		ac->atom_off[r] = 0;
		ac->atom_len[r] = 0;
		short len = ac->rules[r].len;
		if (len <= 0){ continue; } // the old per-rule loop skipped these too
		ac->atom_len[r] = ac_find_atom(ac->rules[r].pointer, len, &ac->atom_off[r]);
		if (ac->atom_len[r] == 0){ ac->wild[ac->nwild++] = r; continue; }
		total += ac->atom_len[r];
		if (ac->atom_len[r] > *maxlen){ *maxlen = ac->atom_len[r]; }
	}
	return total;
}

// pass 2: insert every atom one depth at a time (byte 0 of all atoms, then byte 1, ...),
// so states get numbered in BFS order. cur[r] = the state rule r's atom has reached so far.
static inline void ac_insert_atoms(ac_automaton* ac, int* cur, int maxlen){
	for (int d = 0; d < maxlen; d++){
		for (int r = 0; r < ac->nrules; r++){
			if (ac->atom_len[r] <= d){ continue; }
			unsigned char c = ac->rules[r].pointer[ac->atom_off[r] + d];
			cur[r] = ac_child_or_add(ac, cur[r], c);
		}
	}
}

// pass 3: the state where each atom ends outputs that rule
static inline void ac_attach_outputs(ac_automaton* ac, int* cur){
	for (int r = 0; r < ac->nrules; r++){
		if (ac->atom_len[r] > 0){ ac_add_output(ac, cur[r], r); }
	}
}

// pass 4: full tables for the root and wide states. Returns -1 if out of memory.
static inline int ac_build_dense(ac_automaton* ac){
	int want = 0;
	for (int s = 0; s < ac->nstates; s++){ if (ac_wants_dense(ac, s)){ want++; } }
	ac->dtab = malloc((size_t)want * sizeof(*ac->dtab));
	if (ac->dtab == NULL){ return -1; }
	for (int s = 0; s < ac->nstates; s++){ if (ac_wants_dense(ac, s)){ ac_make_dense(ac, s); } }
	for (int c = 0; c < 256; c++){ if (ac->dtab[0][c] < 0){ ac->dtab[0][c] = 0; } } // the root never fails
	return 0;
}

// pass 5: failure links. BFS order means a parent's link is always set before its children need it.
static inline void ac_link_fail(ac_automaton* ac){
	for (int s = 0; s < ac->nstates; s++){
		for (int u = ac->S[s].fchild; u >= 0; u = ac->S[u].nsib){ ac_set_fail(ac, s, u); }
	}
}

// pass 6: dict links. A state's fail target is shallower, so its dict is already set.
static inline void ac_link_dict(ac_automaton* ac){
	for (int s = 1; s < ac->nstates; s++){ ac_set_dict(ac, s); }
}

// Build the automaton for rules[0 .. nrules-1]. Frees the old one first, so it is safe to call
// after every fetch. Returns 0, or -1 if out of memory (it is then empty and matches nothing).
static inline int ac_build(ac_automaton* ac, rule_entry* rules, int nrules){
	ac_free(ac);
	if (nrules < 0){ nrules = 0; }
	ac->rules = rules;
	ac->nrules = nrules;

	size_t n = nrules > 0 ? (size_t)nrules : 1; // malloc(0) is allowed to return NULL
	ac->atom_off = malloc(n * sizeof(int));
	ac->atom_len = malloc(n * sizeof(int));
	ac->out_next = malloc(n * sizeof(int));
	ac->wild = malloc(n * sizeof(int));
	int* cur = calloc(n, sizeof(int)); // calloc: every rule starts at the root, state 0
	if (!ac->atom_off || !ac->atom_len || !ac->out_next || !ac->wild || !cur){ free(cur); ac_free(ac); return -1; }

	int maxlen;
	long long total = ac_pick_atoms(ac, &maxlen);
	ac->S = malloc((size_t)total * sizeof(ac_state));
	if (ac->S == NULL){ free(cur); ac_free(ac); return -1; }
	ac->S[0] = (ac_state){ .fchild = -1, .nsib = -1, .fail = 0, .dict = 0, .out = -1, .dense = -1, .ch = 0 };
	ac->nstates = 1;

	ac_insert_atoms(ac, cur, maxlen);
	ac_attach_outputs(ac, cur);
	free(cur);
	if (ac_build_dense(ac) < 0){ ac_free(ac); return -1; }
	ac_link_fail(ac);
	ac_link_dict(ac);
	return 0;
}

// ---------------------------------------------------------------- scanning

// feed one payload byte: fall back along failure links until a state has a child on c, then take it
static inline int ac_step(ac_automaton* ac, int s, unsigned char c){
	int g;
	while ((g = ac_child(ac, s, c)) < 0){ s = ac->S[s].fail; }
	return g;
}

// rule r's atom just ended at payload byte i: check the whole rule where it would have to start,
// then its children. Inside the confirm, so a rule missing children never hides a higher one that matches.
static inline int ac_confirm(ac_automaton* ac, int r, unsigned char* data, long long plen, long long i){
	long long start = i + 1 - ac->atom_len[r] - ac->atom_off[r];
	short len = ac->rules[r].len;
	if (start < 0 || start + len > plen){ return 0; } // the rule would hang off the payload
	return rule_matches_here(data + start, ac->rules[r].pointer, len) && rule_children_match(&ac->rules[r], data, plen);
}

// every atom ending at state s (s itself, then down its dict chain). Returns the lowest
// confirmed rule number, or best unchanged. Rules numbered >= best are not even checked.
static inline int ac_check_outputs(ac_automaton* ac, int s, unsigned char* data, long long plen, long long i, int best){
	for (int t = ac->S[s].out >= 0 ? s : ac->S[s].dict; t; t = ac->S[t].dict){
		for (int r = ac->S[t].out; r >= 0; r = ac->out_next[r]){
			if ((best < 0 || r < best) && ac_confirm(ac, r, data, plen, i)){ best = r; }
		}
	}
	return best;
}

// all-wildcard rules match any payload at least as long as they are (if their children are there too): lowest such rule, or -1
static inline int ac_check_wild(ac_automaton* ac, unsigned char* data, long long plen){
	for (int w = 0; w < ac->nwild; w++){
		rule_entry* r = &ac->rules[ac->wild[w]];
		if (r->len <= plen && rule_children_match(r, data, plen)){ return ac->wild[w]; }
	}
	return -1;
}

// Scan one payload in a single pass. Returns the lowest-numbered rule that matches anywhere
// in it, or -1. That is the rule the old per-rule loop alerted on, since it tried r = 0, 1, 2 ...
static inline int ac_scan(ac_automaton* ac, unsigned char* data, long long plen){
	if (ac->S == NULL || data == NULL || plen <= 0){ return -1; }
	int best = ac_check_wild(ac, data, plen);
	int s = 0;
	for (long long i = 0; i < plen && best != 0; i++){ // nothing beats rule 0, so stop early
		s = ac_step(ac, s, data[i]);
		best = ac_check_outputs(ac, s, data, plen, i, best);
	}
	return best;
}

#endif // IDS_AHOCORASICK_H
