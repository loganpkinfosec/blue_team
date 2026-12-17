/* router.h — route table, auth gate, static files. OWNER: crew-1. Public API in ../include/http.h. */
#ifndef SIEM_ROUTER_H
#define SIEM_ROUTER_H
#include "http.h"
/* Set (realpath) static web root. Call once before workers start. */
int router_set_web_root(const char *dir);
/* Dispatch; always fills resp with a complete response (status+body). Returns 0. */
int router_dispatch(const http_req *req, http_resp *resp);
#endif
