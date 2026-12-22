/* The lab's client: one connection, one hello, then it ends (RUN-3).
 *   lab-client HOST PORT 1.2|1.3 CA SNI NAME ALPN[,ALPN] SUITES GROUPS CRT KEY
 * The server's certificate must come from CA and be for NAME. CRT and KEY are
 * the client's own, for a server that asks. "-" is for none: no check at all
 * without a CA, no check of the name, no SNI, no certificate of its own. */
#include "lab.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

int main(int argc, char **argv)
{
    if (argc != 12) {
        fprintf(stderr, "usage: %s HOST PORT 1.2|1.3 CA SNI NAME ALPN[,ALPN] SUITES GROUPS CRT KEY\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *alpn[LAB_MAX_ALPN + 1];
    lab_split(argv[7], alpn);

    mbedtls_net_context conn;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_x509_crt ca, own;
    mbedtls_pk_context key;
    mbedtls_net_init(&conn);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&ssl);
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crt_init(&own);
    mbedtls_pk_init(&key);
    if (psa_crypto_init() != PSA_SUCCESS) {
        return lab_fail("psa_crypto_init", 0);
    }
    int checks = strcmp(argv[4], "-") != 0;
    int ret = checks ? mbedtls_x509_crt_parse_file(&ca, argv[4]) : 0;
    if (ret != 0) {
        return lab_fail("ca", ret);
    }
    ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        return lab_fail("config", ret);
    }
    if (lab_set_version(&conf, argv[3]) != 0 || lab_set_suites_and_groups(&conf, argv[8], argv[9]) != 0) {
        return 2;
    }
    /* A real client always checks. This one can leave it out, to show why. */
    mbedtls_ssl_conf_authmode(&conf, checks ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);
    if (checks) {
        mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    }
    lab_expect(strcmp(argv[6], "-") != 0 ? argv[6] : NULL);
    if (strcmp(argv[10], "-") != 0 &&
        ((ret = mbedtls_x509_crt_parse_file(&own, argv[10])) != 0 ||
         (ret = mbedtls_pk_parse_keyfile(&key, argv[11], NULL)) != 0 ||
         (ret = mbedtls_ssl_conf_own_cert(&conf, &own, &key)) != 0)) {
        return lab_fail("own certificate", ret);
    }
    if (alpn[0] != NULL && (ret = mbedtls_ssl_conf_alpn_protocols(&conf, alpn)) != 0) {
        return lab_fail("alpn", ret);
    }
    lab_observe_conf(&conf, 4);
    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0 ||
        (ret = mbedtls_ssl_set_hostname(&ssl, strcmp(argv[5], "-") != 0 ? argv[5] : NULL)) != 0) {
        return lab_fail("setup", ret);
    }
    lab_observe_ssl(&ssl);
    if ((ret = mbedtls_net_connect(&conn, argv[1], argv[2], MBEDTLS_NET_PROTO_TCP)) != 0) {
        return lab_fail("connect", ret);
    }
    mbedtls_ssl_set_bio(&ssl, &conn, mbedtls_net_send, mbedtls_net_recv, NULL);
    if ((ret = lab_handshake(&ssl)) != 0) {
        lab_fail("handshake", ret);
        lab_close(&conn);
        return 1;
    }

    static const char request[] = "hello?";
    if ((ret = mbedtls_ssl_write(&ssl, (const unsigned char *)request, sizeof request - 1)) < 0) {
        return lab_fail("write", ret);
    }
    lab_event("app.request", "text", request, NULL);
    unsigned char answer[512];
    do {
        /* A TLS 1.3 server may send session tickets before its answer. */
        ret = mbedtls_ssl_read(&ssl, answer, sizeof answer - 1);
    } while (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET || ret == MBEDTLS_ERR_SSL_WANT_READ);
    if (ret <= 0) {
        return lab_fail("read", ret);
    }
    answer[ret] = '\0';
    lab_event("app.answer", "text", (const char *)answer, NULL);
    mbedtls_ssl_close_notify(&ssl);
    lab_close(&conn);
    lab_event("lab.done", NULL);
    return 0;
}
