/* savedq.h — saved queries API (M5): GET/POST /api/queries, DELETE /api/queries/<id>. OWNER: crew-1. */
#ifndef SIEM_SAVEDQ_H
#define SIEM_SAVEDQ_H
#include "http.h"
#include "json.h"

#define SAVEDQ_WH_MAX 64

/* A validated POST /api/queries body. Strings point into the JSON doc, which must outlive it. */
typedef struct {
    str_t name, mode, q, sort, cats[5];   /* sort.n == 0: absent (client default desc) */
    int ncats, nwh, relative;
    uint8_t wh[SAVEDQ_WH_MAX][12];
    int64_t ms, from, to;          /* relative: ms; absolute: from < to */
} savedq_def;

/* Strict validation of the request body (unknown fields rejected). NULL on success, else a short reason. */
const char *savedq_parse(const json_val *root, savedq_def *out);

/* Route handlers (ROUTE_AUTH). Delete takes the id from the path after "/api/queries/". */
int savedq_list(const http_req *req, http_resp *resp);
int savedq_create(const http_req *req, http_resp *resp);
int savedq_delete(const http_req *req, http_resp *resp);
#endif
