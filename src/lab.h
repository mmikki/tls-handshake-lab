/* What the lab's client and server share: structured events, one JSON
 * object per line on stderr, and the callbacks by which Mbed TLS tells what
 * it does (TLS-2). Keys and secrets are printed on purpose (SEC-2). */
#ifndef LAB_H
#define LAB_H

#include <stddef.h>
#include <stdint.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crl.h>
#include <mbedtls/x509_crt.h>

#define LAB_MAX_ALPN 8

/* The version of the events' format, as docs/events.md says when it changes. */
#define LAB_FORMAT 1

/* The first event: the format, and the release of Mbed TLS that this is. */
void lab_started(void);

/* lab_event("tls.sni", "name", name, "found", "yes", NULL): string fields. */
void lab_event(const char *event, ...);

/* From now on each event says as which side it is, "client" or "server", for a
 * program that is both. NULL is for neither. */
void lab_side(const char *name);

/* Registers the debug output, the certificate checks and the key export. */
void lab_observe_conf(mbedtls_ssl_config *conf, int debug_level);
void lab_observe_ssl(mbedtls_ssl_context *ssl);

/* The name a client's peer must have, or NULL to check none. Mbed TLS uses one
 * name for the SNI and for this check: mbedtls_ssl_set_hostname sets the SNI's,
 * and lab_handshake changes it to this one before the certificate comes. */
void lab_expect(const char *name);

/* The CAs' lists of revoked certificates, which the program gave to Mbed TLS
 * too: each check that Mbed TLS makes by one is then reported. */
void lab_lists(const mbedtls_x509_crl *lists);

/* Runs the handshake a step at a time, with an event for each state, and one
 * for what Mbed TLS found wrong with the peer's certificate after the checks
 * that lab_observe_conf reports. */
int lab_handshake(mbedtls_ssl_context *ssl);

/* Early data (TLS 1.3): what lab_handshake does with it from now on. A client
 * sends `text` right after its hello, if the session that it goes on from
 * allows it; NULL is for none. A server gives what comes to `take`, before the
 * handshake is over. */
void lab_early_send(const char *text);
void lab_early_take(void (*take)(const char *text));

/* "1.2" or "1.3": the only version this side takes. */
int lab_set_version(mbedtls_ssl_config *conf, const char *version);

/* The cipher suites and the groups this side takes, as numbers of the TLS
 * registries with commas between, in order; "-" leaves Mbed TLS's own list.
 * The lists must live as long as conf does, so they can be set twice at most:
 * once for each side. */
int lab_set_suites_and_groups(mbedtls_ssl_config *conf, const char *suites, const char *groups);

/* A key that this side has beforehand, and the identity that it goes by. */
#define LAB_MAX_IDENTITY 32
typedef struct {
    char identity[LAB_MAX_IDENTITY + 1];
    unsigned char key[32];
} lab_psk;

/* Reads a file of one line, IDENTITY:KEY with the key in hexadecimal, and
 * records it. */
int lab_read_psk(const char *path, lab_psk *psk);

/* Has TLS 1.3 take nothing but such a key: "with" a fresh key exchange
 * besides, or "without". In TLS 1.2 the cipher suites say which. */
void lab_set_fresh(mbedtls_ssl_config *conf, const char *fresh);

/* "a,b" to a NULL-terminated list, which points into text. */
void lab_split(char *text, const char *list[LAB_MAX_ALPN + 1]);

/* Makes a server overlook that its certificate says it isn't for servers. */
void lab_overlook_usage(mbedtls_x509_crt *crt);

int lab_fail(const char *what, int ret);

/* Stops sending, and reads until the other side has stopped too, or for a
 * second. Closing at once would reset the connection while the other side
 * still sends, and it could lose the alert that says why. */
void lab_close(mbedtls_net_context *conn);

#endif
