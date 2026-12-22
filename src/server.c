/* The lab's server: one connection, one hello, then it ends (RUN-3).
 *   lab-server PORT 1.2|1.3 ALPN[,ALPN] NAME CRT KEY [NAME CRT KEY]...
 * Each NAME is a virtual host with its own certificate. SNI chooses among
 * them; the first is the default, for a client that sends no name. */
#include "lab.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define MAX_HOSTS 4

typedef struct {
    const char *name;
    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
} host_t;

static host_t hosts[MAX_HOSTS];
static size_t n_hosts;
static const char *chosen;

static int on_sni(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *name, size_t len)
{
    (void)ctx;
    char asked[256];
    snprintf(asked, sizeof asked, "%.*s", (int)len, (const char *)name);
    for (size_t i = 0; i < n_hosts; i++) {
        if (strcmp(hosts[i].name, asked) == 0) {
            chosen = hosts[i].name;
            lab_event("tls.sni", "asked", asked, "chosen", chosen, NULL);
            return mbedtls_ssl_set_hs_own_cert(ssl, &hosts[i].crt, &hosts[i].key);
        }
    }
    lab_event("tls.sni", "asked", asked, "chosen", "", NULL);
    return -1; /* Mbed TLS answers with the alert unrecognized_name */
}

int main(int argc, char **argv)
{
    if (argc < 7 || (argc - 4) % 3 != 0 || (argc - 4) / 3 > MAX_HOSTS) {
        fprintf(stderr, "usage: %s PORT 1.2|1.3 ALPN[,ALPN] NAME CRT KEY [NAME CRT KEY]...\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *alpn[LAB_MAX_ALPN + 1];
    lab_split(argv[3], alpn);

    mbedtls_net_context listener, conn;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_net_init(&listener);
    mbedtls_net_init(&conn);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&ssl);
    if (psa_crypto_init() != PSA_SUCCESS) {
        return lab_fail("psa_crypto_init", 0);
    }
    int ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        return lab_fail("config", ret);
    }
    for (int i = 4; i < argc; i += 3) {
        host_t *h = &hosts[n_hosts++];
        h->name = argv[i];
        mbedtls_x509_crt_init(&h->crt);
        mbedtls_pk_init(&h->key);
        if ((ret = mbedtls_x509_crt_parse_file(&h->crt, argv[i + 1])) != 0 ||
            (ret = mbedtls_pk_parse_keyfile(&h->key, argv[i + 2], NULL)) != 0) {
            return lab_fail(h->name, ret);
        }
    }
    chosen = hosts[0].name;
    if (lab_set_version(&conf, argv[2]) != 0) {
        return 2;
    }
    mbedtls_ssl_conf_sni(&conf, on_sni, NULL);
    if ((ret = mbedtls_ssl_conf_own_cert(&conf, &hosts[0].crt, &hosts[0].key)) != 0 ||
        (alpn[0] != NULL && (ret = mbedtls_ssl_conf_alpn_protocols(&conf, alpn)) != 0)) {
        return lab_fail("config", ret);
    }
    lab_observe_conf(&conf, 4);
    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0) {
        return lab_fail("setup", ret);
    }
    lab_observe_ssl(&ssl);

    if ((ret = mbedtls_net_bind(&listener, NULL, argv[1], MBEDTLS_NET_PROTO_TCP)) != 0) {
        return lab_fail("bind", ret);
    }
    lab_event("lab.listening", "port", argv[1], NULL);
    if ((ret = mbedtls_net_accept(&listener, &conn, NULL, 0, NULL)) != 0) {
        return lab_fail("accept", ret);
    }
    mbedtls_ssl_set_bio(&ssl, &conn, mbedtls_net_send, mbedtls_net_recv, NULL);
    if ((ret = lab_handshake(&ssl)) != 0) {
        lab_fail("handshake", ret);
        lab_close(&conn);
        return 1;
    }

    unsigned char request[256];
    ret = mbedtls_ssl_read(&ssl, request, sizeof request - 1);
    if (ret <= 0) {
        return lab_fail("read", ret);
    }
    request[ret] = '\0';
    lab_event("app.request", "text", (const char *)request, NULL);
    char answer[512];
    const char *protocol = mbedtls_ssl_get_alpn_protocol(&ssl);
    if (protocol != NULL && strcmp(protocol, "hello/2") == 0) {
        snprintf(answer, sizeof answer, "{\"hello\":\"world\",\"host\":\"%s\"}", chosen);
    } else {
        snprintf(answer, sizeof answer, "hello world from %s", chosen);
    }
    ret = mbedtls_ssl_write(&ssl, (const unsigned char *)answer, strlen(answer));
    if (ret < 0) {
        return lab_fail("write", ret);
    }
    lab_event("app.answer", "text", answer, NULL);
    mbedtls_ssl_close_notify(&ssl);
    lab_close(&conn);
    lab_event("lab.done", NULL);
    return 0;
}
