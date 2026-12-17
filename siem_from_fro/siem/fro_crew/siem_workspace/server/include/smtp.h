/* smtp.h — minimal SMTP submission client: implicit TLS (verified chain + hostname, TLS >= 1.2), AUTH PLAIN,
 * one message, one recipient (PLAN.md M13 D62). OWNER: crew-1. CA store: OpenSSL defaults (SSL_CERT_FILE honoured). */
#ifndef SIEM_SMTP_H
#define SIEM_SMTP_H
#include <stddef.h>

typedef struct smtp_cfg {
    const char *host;           /* DNS name, verified against the certificate */
    int port;
    const char *user, *pass;    /* AUTH PLAIN; the caller wipes pass */
    int connect_ms, io_ms;      /* per-operation timeouts */
} smtp_cfg;

/* Sends text/plain UTF-8 `body` (LF or CRLF lines; dot-stuffed here). Header values with CR/LF/control chars,
 * addresses with <>, are refused (-EINVAL). Returns 0 or <0; err gets a short reason without secrets. */
int smtp_send(const smtp_cfg *c, const char *from, const char *to, const char *subject, const char *body,
              char *err, size_t errn);
#endif
