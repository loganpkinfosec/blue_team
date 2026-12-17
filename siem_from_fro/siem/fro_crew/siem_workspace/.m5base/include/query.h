/* query.h — "simple" search-string language (D19). CONTRACT OWNER: Fro. IMPLEMENTER: crew-3 (server/src/query.c).
 * Grammar:  expr := and_expr ("OR" and_expr)* ; and_expr := term (["AND"] term)* ; term := WORD | "quoted text"
 *   AND/OR case-insensitive keywords; adjacency = AND; AND binds tighter than OR; no parentheses, no NOT (not asked for).
 *   Each term is compiled with ac_pattern_compile() text syntax (so ? = any byte, \? literal), or hex if it is {..}.
 *   Max 64 terms. Matching is case-sensitive, on the raw event bytes. */
#ifndef SIEM_QUERY_H
#define SIEM_QUERY_H

#include "common.h"
#include "ac.h"

typedef struct sq_query sq_query;
int  sq_parse(const char *s, size_t n, sq_query **out, char *err, size_t errn);   /* -EINVAL + err on bad input */
int  sq_nterms(const sq_query *q);
const ac_rule *sq_terms(const sq_query *q);          /* array of sq_nterms() rules, ready for ac_build() */
int  sq_eval(const sq_query *q, uint64_t matched);   /* bit i set = term i matched; returns 1 if the expr is true */
void sq_free(sq_query *q);

#endif
