/* The lab's client: one hello on one connection, or on a second one too, and
 * then it ends (RUN-3).
 *   lab-client HOST PORT 1.2|1.3|1.3,1.2 CA SNI NAME ALPN[,ALPN] SUITES GROUPS CRT KEY once|ticket|id PSK FRESH EARLY LISTS
 * The server's certificate must come from CA and be for NAME. CRT and KEY are
 * the client's own, for a server that asks. "-" is for none: no check at all
 * without a CA, no check of the name, no SNI, no certificate of its own.
 * With "ticket" it keeps the ticket that the server gives it, and shows it on
 * the second connection to resume the session. With "id" it takes no ticket,
 * and shows the ID that a TLS 1.2 server gave the session. PSK is the file of a key that
 * it shares with the server, to use instead of certificates, and FRESH is with or
 * without: whether they do a fresh key exchange too. EARLY is early or
 * "-": whether it sends the second connection's request as early data. LISTS is
 * a file with the CAs' lists of revoked certificates (CRLs). */
#include "lab.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

static int kept; /* is there a session to go on from? */

/* One connection, which goes on from `session` if there is one. If `keep`, what
 * a later one needs to go on from this one is put there. */
static int hello(char **argv, const mbedtls_ssl_config *conf, mbedtls_ssl_session *session, int keep, int early)
{
    /* An order, unlike a greeting, makes a difference if it is done twice. */
    const char *request = early ? "order!" : "hello?";
    lab_early_send(early ? request : NULL);
    mbedtls_net_context conn;
    mbedtls_ssl_context ssl;
    mbedtls_net_init(&conn);
    mbedtls_ssl_init(&ssl);
    int ret;
    if ((ret = mbedtls_ssl_setup(&ssl, conf)) != 0 ||
        (ret = mbedtls_ssl_set_hostname(&ssl, strcmp(argv[5], "-") != 0 ? argv[5] : NULL)) != 0 ||
        (kept && (ret = mbedtls_ssl_set_session(&ssl, session)) != 0)) {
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

    /* TLS 1.2's ticket or ID comes in the handshake, and 1.3's ticket after it. */
    if (keep && mbedtls_ssl_get_version_number(&ssl) == MBEDTLS_SSL_VERSION_TLS1_2) {
        if ((ret = mbedtls_ssl_get_session(&ssl, session)) != 0) {
            return lab_fail("session", ret);
        }
        kept = 1;
    }
    int sent = early ? mbedtls_ssl_get_early_data_status(&ssl) : MBEDTLS_SSL_EARLY_DATA_STATUS_NOT_INDICATED;
    if (sent != MBEDTLS_SSL_EARLY_DATA_STATUS_NOT_INDICATED) {
        lab_event("tls.early_data", "result", sent == MBEDTLS_SSL_EARLY_DATA_STATUS_ACCEPTED ? "taken" : "refused", NULL);
    }
    if (sent != MBEDTLS_SSL_EARLY_DATA_STATUS_ACCEPTED) {
        if ((ret = mbedtls_ssl_write(&ssl, (const unsigned char *)request, strlen(request))) < 0) {
            return lab_fail("write", ret);
        }
        lab_event("app.request", "text", request, NULL);
    }
    unsigned char answer[512];
    do {
        /* A TLS 1.3 server may send session tickets before its answer. */
        ret = mbedtls_ssl_read(&ssl, answer, sizeof answer - 1);
        if (keep && ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            int got = mbedtls_ssl_get_session(&ssl, session);
            if (got != 0) {
                return lab_fail("session", got);
            }
            kept = 1;
        }
    } while (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET || ret == MBEDTLS_ERR_SSL_WANT_READ);
    if (ret <= 0) {
        return lab_fail("read", ret);
    }
    answer[ret] = '\0';
    lab_event("app.answer", "text", (const char *)answer, NULL);
    mbedtls_ssl_close_notify(&ssl);
    lab_close(&conn);
    mbedtls_ssl_free(&ssl);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 17) {
        fprintf(stderr, "usage: %s HOST PORT 1.2|1.3|1.3,1.2 CA SNI NAME ALPN[,ALPN] SUITES GROUPS CRT KEY once|ticket|id PSK FRESH EARLY LISTS\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    lab_started();
    const char *alpn[LAB_MAX_ALPN + 1];
    lab_split(argv[7], alpn);

    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca, own;
    mbedtls_pk_context key;
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crl lists;
    mbedtls_x509_crt_init(&ca);
    mbedtls_x509_crl_init(&lists);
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
        int listed = strcmp(argv[16], "-") != 0;
        if (listed && (ret = mbedtls_x509_crl_parse_file(&lists, argv[16])) != 0) {
            return lab_fail("lists", ret);
        }
        /* Without a list from a CA, Mbed TLS doesn't look whether that CA has revoked anything. */
        mbedtls_ssl_conf_ca_chain(&conf, &ca, listed ? &lists : NULL);
        lab_lists(listed ? &lists : NULL);
    }
    lab_expect(strcmp(argv[6], "-") != 0 ? argv[6] : NULL);
    if (strcmp(argv[10], "-") != 0 &&
        ((ret = mbedtls_x509_crt_parse_file(&own, argv[10])) != 0 ||
         (ret = mbedtls_pk_parse_keyfile(&key, argv[11], NULL)) != 0 ||
         (ret = mbedtls_ssl_conf_own_cert(&conf, &own, &key)) != 0)) {
        return lab_fail("own certificate", ret);
    }
    lab_psk psk;
    if (strcmp(argv[13], "-") != 0) {
        if (lab_read_psk(argv[13], &psk) != 0) {
            return 2;
        }
        lab_set_fresh(&conf, argv[14]);
        if ((ret = mbedtls_ssl_conf_psk(&conf, psk.key, sizeof psk.key, (const unsigned char *)psk.identity,
                                        strlen(psk.identity))) != 0) {
            return lab_fail("pre-shared key", ret);
        }
    }
    if (alpn[0] != NULL && (ret = mbedtls_ssl_conf_alpn_protocols(&conf, alpn)) != 0) {
        return lab_fail("alpn", ret);
    }
    lab_observe_conf(&conf, 4);
    mbedtls_ssl_session session;
    mbedtls_ssl_session_init(&session);
    int again = strcmp(argv[12], "once") != 0, by_id = strcmp(argv[12], "id") == 0;
    if (by_id) {
        mbedtls_ssl_conf_session_tickets(&conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
    }
    int early = strcmp(argv[15], "early") == 0;
    if (early) {
        mbedtls_ssl_conf_early_data(&conf, MBEDTLS_SSL_EARLY_DATA_ENABLED);
    }
    if ((ret = hello(argv, &conf, &session, again, 0)) != 0) {
        return ret;
    }
    if (again) {
        lab_event("lab.reconnect", "with", !kept ? "nothing" : by_id ? "session id" : "ticket", NULL);
        if ((ret = hello(argv, &conf, &session, 0, early)) != 0) {
            return ret;
        }
    }
    lab_event("lab.done", NULL);
    return 0;
}
