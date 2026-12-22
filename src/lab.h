/* What the lab's client and server share: structured events, one JSON
 * object per line on stderr, and the callbacks by which Mbed TLS tells what
 * it does (TLS-2). Keys and secrets are printed on purpose (SEC-2). */
#ifndef LAB_H
#define LAB_H

#include <stddef.h>
#include <stdint.h>

#include <mbedtls/ssl.h>

#define LAB_MAX_ALPN 8

/* lab_event("tls.sni", "name", name, "found", "yes", NULL): string fields. */
void lab_event(const char *event, ...);

/* Registers the debug output, the certificate checks and the key export. */
void lab_observe_conf(mbedtls_ssl_config *conf, int debug_level);
void lab_observe_ssl(mbedtls_ssl_context *ssl);

/* Runs the handshake a step at a time, with an event for each state. */
int lab_handshake(mbedtls_ssl_context *ssl);

/* "a,b" to a NULL-terminated list, which points into text. */
void lab_split(char *text, const char *list[LAB_MAX_ALPN + 1]);

int lab_fail(const char *what, int ret);

#endif
