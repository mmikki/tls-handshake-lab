/* The lab's attacker in between: someone with a leaked pre-shared key (LES-9),
 * with the stolen key of the server's certificate (LES-12), or with a certificate
 * that they made with a CA's stolen key (LES-14), who is the server to the client and
 * the client to the server. One hello from the client, and then it ends.
 *   lab-between PORT 1.2|1.3|1.3,1.2 ALPN SUITES GROUPS HOST PORT 1.2|1.3|1.3,1.2 SNI ALPN SUITES GROUPS PSK FRESH CRT KEY WHOSE
 * The first five are what it takes from the client, on PORT, and the next
 * seven where the server is and what it offers there. "-" is for none, or for
 * Mbed TLS's own list. PSK is the file of the key, and FRESH is with or
 * without: whether there is a fresh key exchange too, on both sides. CRT and
 * KEY are for the client, and WHOSE is server, if they are the server's own, or
 * else made: lab/forger.py told of that. The server gets no certificate.
 * Two connections, each with its own keys: what comes in on one is decrypted,
 * read and changed, and encrypted again for the other. Every event of a
 * connection says as which side it is. */
#include "lab.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define TO_THE_CLIENT "server" /* what it is on that connection */
#define TO_THE_SERVER "client"

typedef struct {
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_net_context conn;
    const char *alpn[LAB_MAX_ALPN + 1];
} side_t;

static mbedtls_x509_crt stolen; /* the server's certificate, if they have its key, or one like it */
static mbedtls_pk_context stolen_key;

/* As lab-client and lab-server set themselves up. */
static int prepare(side_t *s, int endpoint, char *version, char *alpn, char *suites, char *groups, const lab_psk *psk,
                   const char *fresh)
{
    mbedtls_ssl_config_init(&s->conf);
    mbedtls_ssl_init(&s->ssl);
    mbedtls_net_init(&s->conn);
    lab_split(alpn, s->alpn);
    int ret = mbedtls_ssl_config_defaults(&s->conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        return lab_fail("config", ret);
    }
    if (lab_set_version(&s->conf, version) != 0 || lab_set_suites_and_groups(&s->conf, suites, groups) != 0) {
        return 2;
    }
    if (psk != NULL) {
        lab_set_fresh(&s->conf, fresh);
        ret = mbedtls_ssl_conf_psk(&s->conf, psk->key, sizeof psk->key, (const unsigned char *)psk->identity,
                                   strlen(psk->identity));
    } else if (endpoint == MBEDTLS_SSL_IS_SERVER) {
        ret = mbedtls_ssl_conf_own_cert(&s->conf, &stolen, &stolen_key);
    } else { /* they know whom they connect to */
        mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    if (ret != 0 || (s->alpn[0] != NULL && (ret = mbedtls_ssl_conf_alpn_protocols(&s->conf, s->alpn)) != 0)) {
        return lab_fail("config", ret);
    }
    lab_observe_conf(&s->conf, 4);
    if ((ret = mbedtls_ssl_setup(&s->ssl, &s->conf)) != 0) {
        return lab_fail("setup", ret);
    }
    lab_observe_ssl(&s->ssl);
    mbedtls_ssl_set_bio(&s->ssl, &s->conn, mbedtls_net_send, mbedtls_net_recv, NULL);
    return 0;
}

/* Reads what the other side says, as a text. */
static int hear(side_t *s, const char *event, char *text, size_t size)
{
    int ret;
    do {
        ret = mbedtls_ssl_read(&s->ssl, (unsigned char *)text, size - 1);
    } while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET);
    if (ret <= 0) {
        return lab_fail("read", ret);
    }
    text[ret] = '\0';
    lab_event(event, "text", text, NULL);
    return 0;
}

static int say(side_t *s, const char *event, const char *text)
{
    int ret = mbedtls_ssl_write(&s->ssl, (const unsigned char *)text, strlen(text));
    if (ret < 0) {
        return lab_fail("write", ret);
    }
    lab_event(event, "text", text, NULL);
    return 0;
}

static void finish(side_t *s)
{
    mbedtls_ssl_close_notify(&s->ssl);
    lab_close(&s->conn);
    mbedtls_ssl_free(&s->ssl);
}

/* Takes out of the server's answer that it has done an order, in either of the
 * lab's protocols, so that the client sees nothing of it. */
static void hide_order(char *answer)
{
    static const char *const counts[] = {",\"orders\":", ", orders so far: "};
    for (size_t i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        char *at = strstr(answer, counts[i]);
        if (at != NULL) {
            char *after = at + strlen(counts[i]);
            after += strspn(after, "0123456789");
            memmove(at, after, strlen(after) + 1);
        }
    }
}

/* Asks the server for something else than the client did. */
static int ask(char **argv, const lab_psk *psk, char *answer, size_t size)
{
    static side_t server;
    int ret;
    lab_side(TO_THE_SERVER);
    lab_expect(NULL); /* from here on lab_handshake is a client's */
    if ((ret = prepare(&server, MBEDTLS_SSL_IS_CLIENT, argv[8], argv[10], argv[11], argv[12], psk, argv[14])) != 0) {
        return ret;
    }
    if ((ret = mbedtls_ssl_set_hostname(&server.ssl, strcmp(argv[9], "-") != 0 ? argv[9] : NULL)) != 0) {
        return lab_fail("setup", ret);
    }
    if ((ret = mbedtls_net_connect(&server.conn, argv[6], argv[7], MBEDTLS_NET_PROTO_TCP)) != 0) {
        return lab_fail("connect", ret);
    }
    if ((ret = lab_handshake(&server.ssl)) != 0) {
        lab_fail("handshake", ret);
        lab_close(&server.conn);
        return 1;
    }
    if (say(&server, "app.request", "order!") != 0 || hear(&server, "app.answer", answer, size) != 0) {
        return 1;
    }
    finish(&server);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 18) {
        fprintf(stderr, "usage: %s PORT 1.2|1.3|1.3,1.2 ALPN SUITES GROUPS HOST PORT 1.2|1.3|1.3,1.2 SNI ALPN SUITES GROUPS PSK FRESH CRT KEY WHOSE\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    lab_started();
    if (psa_crypto_init() != PSA_SUCCESS) {
        return lab_fail("psa_crypto_init", 0);
    }
    int ret;
    lab_psk own, *psk = NULL;
    if (strcmp(argv[13], "-") != 0) {
        if (lab_read_psk(argv[13], &own) != 0) {
            return 2;
        }
        psk = &own;
    } else {
        mbedtls_x509_crt_init(&stolen);
        mbedtls_pk_init(&stolen_key);
        if ((ret = mbedtls_x509_crt_parse_file(&stolen, argv[15])) != 0 ||
            (ret = mbedtls_pk_parse_keyfile(&stolen_key, argv[16], NULL)) != 0) {
            return lab_fail("stolen certificate", ret);
        }
        if (strcmp(argv[17], "server") == 0) {
            char subject[256];
            mbedtls_x509_dn_gets(subject, sizeof subject, &stolen.subject);
            lab_event("lab.stolen", "whose", "server", "subject", subject, NULL);
        }
        lab_overlook_usage(&stolen); /* whatever it says, they try */
    }
    mbedtls_net_context listener;
    mbedtls_net_init(&listener);
    ret = mbedtls_net_bind(&listener, NULL, argv[1], MBEDTLS_NET_PROTO_TCP);
    if (ret != 0) {
        return lab_fail("bind", ret);
    }

    static side_t client;
    lab_side(TO_THE_CLIENT);
    if ((ret = prepare(&client, MBEDTLS_SSL_IS_SERVER, argv[2], argv[3], argv[4], argv[5], psk, argv[14])) != 0) {
        return ret;
    }
    lab_side(NULL);
    lab_event("lab.listening", "port", argv[1], NULL);
    lab_side(TO_THE_CLIENT);
    if ((ret = mbedtls_net_accept(&listener, &client.conn, NULL, 0, NULL)) != 0) {
        return lab_fail("accept", ret);
    }
    if ((ret = lab_handshake(&client.ssl)) != 0) {
        lab_fail("handshake", ret);
        lab_close(&client.conn);
        return 1;
    }
    char request[256], answer[512];
    if (hear(&client, "app.request", request, sizeof request) != 0) {
        return 1;
    }
    ret = ask(argv, psk, answer, sizeof answer);
    lab_side(TO_THE_CLIENT);
    if (ret == 0) {
        hide_order(answer);
        ret = say(&client, "app.answer", answer);
    }
    finish(&client);
    lab_side(NULL);
    if (ret == 0) {
        lab_event("lab.done", NULL);
    }
    return ret;
}
