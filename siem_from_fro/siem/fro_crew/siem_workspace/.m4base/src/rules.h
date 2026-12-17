/* rules.h — enabled simple rules compiled into one refcounted Aho-Corasick snapshot. OWNER: crew-1. */
#ifndef SIEM_RULES_H
#define SIEM_RULES_H
#include "ac.h"
#include "mongo.h"

typedef struct rule_meta { uint8_t oid[12]; char name[129]; unsigned cats; /* bit per category, 0 = all */ } rule_meta;

typedef struct rules_snap {
    _Atomic int ref;
    ac_automaton *ac;
    rule_meta *meta;     /* meta[i] describes automaton rule i */
    int n;
} rules_snap;

/* Category name → bit (1..5), 0 if not a known category. */
unsigned rules_cat_bit(const char *s, size_t n);

/* Reload enabled simple rules from the `rules` collection and publish a new snapshot (serialized).
 * A stored rule that does not compile is skipped and logged. 0 or negative errno (old snapshot kept). */
int rules_rebuild(mongo_conn *c);
/* Publishes ac/meta (ownership passes to the snapshot). Used by rules_rebuild and tests. */
int rules_publish(ac_automaton *ac, rule_meta *meta, int n);
int rules_loaded(void);          /* 1 once any snapshot was published */
uint64_t rules_gen(void);        /* bumps on every publish: cheap "did it change" check */
int rules_count(void);           /* rules in the current snapshot (lock-free) */
rules_snap *rules_acquire(void); /* NULL before the first publish */
void rules_release(rules_snap *s);
void rules_fini(void);
#endif
