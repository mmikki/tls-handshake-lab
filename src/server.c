/* The lab's server: one hello on one connection, or on a second one too, and
 * then it ends (RUN-3).
 *   lab-server PORT 1.2|1.3|1.3,1.2 ALPN[,ALPN] SUITES GROUPS AUTH CLIENT_CA TICKETS USAGE PSK FRESH UNNAMED EARLY LISTS NAME CRT KEY [NAME CRT KEY]...
 * Each NAME is a virtual host with its own certificate. SNI chooses among
 * them; the first is the default, for a client that sends no name. AUTH is no,
 * optional or required: whether the client is asked for a certificate, which
 * one of CLIENT_CA must have issued. TICKETS is none, for one connection
 * without a ticket; keep, for two, where the first gives a ticket for the
 * second; or lose, where the server has another key for its tickets by then.
 * Without tickets, it is remember, where the server keeps a TLS 1.2 session
 * itself, by its ID; or forget, where it has lost it by then. Or again, where a
 * second client comes, and nothing goes on from the first.
 * USAGE is mind or ignore: whether the server minds that a certificate of its
 * own isn't for servers. PSK is the file of a key that it shares with a client,
 * to use instead of certificates, or "-", and FRESH is with or without: whether
 * they do a fresh key exchange too. UNNAMED is take or refuse: what the
 * server does with a client that names no protocol (ALPN).
 * EARLY is whether the server takes a request as early data (TLS 1.3): no; take;
 * refuse, where it no longer does on the second connection; replay, where a third
 * connection comes, from someone who sends the client's first messages again; or
 * replay-once, the same, but the server takes each ticket only once. LISTS is a
 * file with the clients' CA's list of revoked certificates (CRL), which the
 * server gets before the second connection, or "-". */
#include "lab.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl_cache.h>
#include <mbedtls/ssl_ticket.h>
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

/* The names of the hosts, in the order they were given. */
static const char *all_hosts(void)
{
    static char all[MAX_HOSTS * 64];
    for (size_t i = 0, at = 0; i < n_hosts && at < sizeof all; i++) {
        at += (size_t)snprintf(all + at, sizeof all - at, "%s%s", i > 0 ? ", " : "", hosts[i].name);
    }
    return all;
}

static int on_sni(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *name, size_t len)
{
    (void)ctx;
    char asked[256];
    snprintf(asked, sizeof asked, "%.*s", (int)len, (const char *)name);
    for (size_t i = 0; i < n_hosts; i++) {
        if (strcmp(hosts[i].name, asked) == 0) {
            chosen = hosts[i].name;
            lab_event("tls.sni", "asked", asked, "hosts", all_hosts(), "chosen", chosen, NULL);
            return mbedtls_ssl_set_hs_own_cert(ssl, &hosts[i].crt, &hosts[i].key);
        }
    }
    lab_event("tls.sni", "asked", asked, "hosts", all_hosts(), "chosen", "", NULL);
    return -1; /* Mbed TLS answers with the alert unrecognized_name */
}

/* Once the whole hello is read: refuses a client that names no protocol. Mbed
 * TLS leaves that to the program, and so the alert too. */
static int on_hello(mbedtls_ssl_context *ssl)
{
    if (mbedtls_ssl_get_alpn_protocol(ssl) != NULL) {
        return 0;
    }
    lab_event("tls.no_alpn", NULL);
    int ret = mbedtls_ssl_send_alert_message(ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                                             MBEDTLS_SSL_ALERT_MSG_NO_APPLICATION_PROTOCOL);
    return ret != 0 ? ret : MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL;
}

static lab_psk shared;
static const char *client_identity; /* the client's, once its key is looked up */

/* The client says which key it has. Mbed TLS checks then that it has it. */
static int on_psk(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *identity, size_t len)
{
    (void)ctx;
    char asked[256];
    for (size_t i = 0; i < len; i++) {
        if (identity[i] < 0x20 || identity[i] > 0x7E) {
            return -1; /* not a name but a ticket, which couldn't be opened */
        }
    }
    snprintf(asked, sizeof asked, "%.*s", (int)len, (const char *)identity);
    int known = strcmp(asked, shared.identity) == 0;
    lab_event("tls.psk", "identity", asked, "result", known ? "known" : "unknown", NULL);
    if (!known) {
        return -1;
    }
    client_identity = shared.identity;
    return mbedtls_ssl_set_hs_psk(ssl, shared.key, sizeof shared.key);
}

/* The key that seals the tickets, which only the server has. */
static int new_ticket_key(mbedtls_ssl_ticket_context *tickets)
{
    mbedtls_ssl_ticket_free(tickets);
    mbedtls_ssl_ticket_init(tickets);
    return mbedtls_ssl_ticket_setup(tickets, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256, 3600);
}

/* The tickets that were used, by their hashes, and on which connection. */
#define MAX_USED 8
static struct {
    unsigned char hash[32];
    int connection;
} used[MAX_USED];
static size_t n_used;
static int connection; /* the number of this one, from 1 */

/* Opens a ticket, if it wasn't used before. Mbed TLS leaves this to the
 * program: a ticket says nothing itself of how often it was used. After a
 * HelloRetryRequest the same connection shows its ticket again. */
static int open_once(void *ctx, mbedtls_ssl_session *session, unsigned char *ticket, size_t len)
{
    unsigned char hash[32];
    size_t hash_len;
    if (psa_hash_compute(PSA_ALG_SHA_256, ticket, len, hash, sizeof hash, &hash_len) != PSA_SUCCESS) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    int ret = mbedtls_ssl_ticket_parse(ctx, session, ticket, len); /* it writes over the ticket */
    if (ret != 0) {
        return ret;
    }
    for (size_t i = 0; i < n_used; i++) {
        if (memcmp(used[i].hash, hash, sizeof hash) == 0) {
            if (used[i].connection == connection) {
                return 0;
            }
            lab_event("tls.ticket", "result", "used before", NULL);
            return MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED;
        }
    }
    if (n_used == MAX_USED) {
        return MBEDTLS_ERR_SSL_SESSION_TICKET_EXPIRED; /* it can't remember this one, so it doesn't take it */
    }
    memcpy(used[n_used].hash, hash, sizeof hash);
    used[n_used++].connection = connection;
    lab_event("tls.ticket", "result", "first use", NULL);
    return 0;
}

static int orders;       /* how many it has done */
static int early_answer; /* whether this connection's request came as early data */

/* Does what the client asks. For an order, that is to count it. */
static void act_on(const char *request)
{
    if (strcmp(request, "order!") == 0) {
        char count[12];
        snprintf(count, sizeof count, "%d", ++orders);
        lab_event("app.order", "orders", count, NULL);
    }
}

static void on_early(const char *request)
{
    early_answer = 1;
    act_on(request);
}

/* The sessions that the server remembers, by their IDs. TLS 1.3 has none. */
static mbedtls_ssl_cache_context sessions;
static int remembered; /* whether it has had any */

static void session_event(const unsigned char *id, size_t len, const char *result)
{
    char hex[2 * 32 + 1] = "";
    for (size_t i = 0; i < len && i < 32; i++) {
        snprintf(hex + 2 * i, 3, "%02x", id[i]);
    }
    lab_event("tls.session", "id", hex, "result", result, NULL);
}

static int on_session_asked(void *ctx, const unsigned char *id, size_t len, mbedtls_ssl_session *session)
{
    int ret = mbedtls_ssl_cache_get(ctx, id, len, session);
    session_event(id, len, ret == 0 ? "known" : "unknown");
    return ret;
}

static int on_session_made(void *ctx, const unsigned char *id, size_t len, const mbedtls_ssl_session *session)
{
    int ret = mbedtls_ssl_cache_set(ctx, id, len, session);
    if (ret == 0) {
        remembered = 1;
        session_event(id, len, "kept");
    }
    return ret;
}

static int protocol_is(const mbedtls_ssl_context *ssl, const char *name)
{
    const char *protocol = mbedtls_ssl_get_alpn_protocol(ssl);
    return protocol != NULL && strcmp(protocol, name) == 0;
}

/* One connection: takes it, shakes hands and answers. */
static int answer_one(mbedtls_net_context *listener, const mbedtls_ssl_config *conf)
{
    mbedtls_net_context conn;
    mbedtls_ssl_context ssl;
    mbedtls_net_init(&conn);
    mbedtls_ssl_init(&ssl);
    chosen = hosts[0].name;
    client_identity = NULL;
    connection++;
    early_answer = 0;
    int ret;
    if ((ret = mbedtls_ssl_setup(&ssl, conf)) != 0) {
        return lab_fail("setup", ret);
    }
    lab_observe_ssl(&ssl);
    if ((ret = mbedtls_net_accept(listener, &conn, NULL, 0, NULL)) != 0) {
        return lab_fail("accept", ret);
    }
    mbedtls_ssl_set_bio(&ssl, &conn, mbedtls_net_send, mbedtls_net_recv, NULL);
    if ((ret = lab_handshake(&ssl)) != 0) {
        lab_fail("handshake", ret);
        lab_close(&conn);
        return 1;
    }

    if (!early_answer) {
        unsigned char request[256];
        ret = mbedtls_ssl_read(&ssl, request, sizeof request - 1);
        if (ret <= 0) {
            return lab_fail("read", ret);
        }
        request[ret] = '\0';
        lab_event("app.request", "text", (const char *)request, NULL);
        act_on((const char *)request);
    }
    /* Who the client is: only what a checked certificate or its key says. */
    char client[128] = "";
    if (client_identity != NULL) {
        snprintf(client, sizeof client, "%s", client_identity);
    }
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&ssl);
    if (peer != NULL && mbedtls_ssl_get_verify_result(&ssl) == 0) {
        mbedtls_x509_dn_gets(client, sizeof client, &peer->subject);
    }
    char answer[512], count[32] = "";
    int json = protocol_is(&ssl, "hello/2");
    if (orders > 0) {
        snprintf(count, sizeof count, json ? ",\"orders\":%d" : ", orders so far: %d", orders);
    }
    if (json) {
        snprintf(answer, sizeof answer, "{\"hello\":\"world\",\"host\":\"%s\"%s%s%s%s}", chosen,
                 client[0] ? ",\"client\":\"" : "", client, client[0] ? "\"" : "", count);
    } else {
        snprintf(answer, sizeof answer, "hello %s from %s%s", client[0] ? client : "world", chosen, count);
    }
    ret = mbedtls_ssl_write(&ssl, (const unsigned char *)answer, strlen(answer));
    if (ret < 0) {
        return lab_fail("write", ret);
    }
    lab_event("app.answer", "text", answer, NULL);
    mbedtls_ssl_close_notify(&ssl);
    lab_close(&conn);
    mbedtls_ssl_free(&ssl);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 18 || (argc - 15) % 3 != 0 || (argc - 15) / 3 > MAX_HOSTS) {
        fprintf(stderr, "usage: %s PORT 1.2|1.3|1.3,1.2 ALPN[,ALPN] SUITES GROUPS AUTH CLIENT_CA TICKETS USAGE PSK FRESH UNNAMED EARLY LISTS NAME CRT KEY [NAME CRT KEY]...\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    lab_started();
    const char *alpn[LAB_MAX_ALPN + 1];
    lab_split(argv[3], alpn);

    mbedtls_net_context listener;
    mbedtls_ssl_config conf;
    mbedtls_net_init(&listener);
    mbedtls_ssl_config_init(&conf);
    if (psa_crypto_init() != PSA_SUCCESS) {
        return lab_fail("psa_crypto_init", 0);
    }
    int ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        return lab_fail("config", ret);
    }
    for (int i = 15; i < argc; i += 3) {
        host_t *h = &hosts[n_hosts++];
        h->name = argv[i];
        mbedtls_x509_crt_init(&h->crt);
        mbedtls_pk_init(&h->key);
        if ((ret = mbedtls_x509_crt_parse_file(&h->crt, argv[i + 1])) != 0 ||
            (ret = mbedtls_pk_parse_keyfile(&h->key, argv[i + 2], NULL)) != 0) {
            return lab_fail(h->name, ret);
        }
        if (strcmp(argv[9], "ignore") == 0) {
            lab_overlook_usage(&h->crt);
        }
    }
    if (lab_set_version(&conf, argv[2]) != 0 || lab_set_suites_and_groups(&conf, argv[4], argv[5]) != 0) {
        return 2;
    }
    mbedtls_x509_crt client_ca;
    mbedtls_x509_crt_init(&client_ca);
    if (strcmp(argv[6], "no") != 0) {
        if ((ret = mbedtls_x509_crt_parse_file(&client_ca, argv[7])) != 0) {
            return lab_fail("client ca", ret);
        }
        mbedtls_ssl_conf_ca_chain(&conf, &client_ca, NULL);
        mbedtls_ssl_conf_authmode(&conf, strcmp(argv[6], "optional") == 0 ? MBEDTLS_SSL_VERIFY_OPTIONAL
                                                                          : MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    if (strcmp(argv[10], "-") != 0) {
        if (lab_read_psk(argv[10], &shared) != 0) {
            return 2;
        }
        lab_set_fresh(&conf, argv[11]);
        mbedtls_ssl_conf_psk_cb(&conf, on_psk, NULL);
    }
    mbedtls_ssl_conf_sni(&conf, on_sni, NULL);
    if (strcmp(argv[12], "refuse") == 0) {
        mbedtls_ssl_conf_cert_cb(&conf, on_hello);
    }
    if ((ret = mbedtls_ssl_conf_own_cert(&conf, &hosts[0].crt, &hosts[0].key)) != 0 ||
        (alpn[0] != NULL && (ret = mbedtls_ssl_conf_alpn_protocols(&conf, alpn)) != 0)) {
        return lab_fail("config", ret);
    }
    lab_observe_conf(&conf, 4);
    mbedtls_x509_crl lists;
    mbedtls_x509_crl_init(&lists);
    mbedtls_ssl_ticket_context tickets;
    mbedtls_ssl_ticket_init(&tickets);
    int again = strcmp(argv[8], "none") != 0;
    int by_id = strcmp(argv[8], "remember") == 0 || strcmp(argv[8], "forget") == 0;
    mbedtls_ssl_cache_init(&sessions);
    if (by_id) {
        mbedtls_ssl_conf_session_cache(&conf, &sessions, on_session_asked, on_session_made);
    } else if (again && strcmp(argv[8], "again") != 0) {
        if ((ret = new_ticket_key(&tickets)) != 0) {
            return lab_fail("ticket key", ret);
        }
        mbedtls_ssl_conf_session_tickets_cb(&conf, mbedtls_ssl_ticket_write,
                                            strcmp(argv[13], "replay-once") == 0 ? open_once : mbedtls_ssl_ticket_parse,
                                            &tickets);
    }
    int early = strcmp(argv[13], "no") != 0, replayed = strncmp(argv[13], "replay", 6) == 0;
    if (early) {
        mbedtls_ssl_conf_early_data(&conf, MBEDTLS_SSL_EARLY_DATA_ENABLED);
        lab_early_take(on_early);
    }

    if ((ret = mbedtls_net_bind(&listener, NULL, argv[1], MBEDTLS_NET_PROTO_TCP)) != 0) {
        return lab_fail("bind", ret);
    }
    lab_event("lab.listening", "port", argv[1], "hosts", all_hosts(), NULL);
    if ((ret = answer_one(&listener, &conf)) != 0) {
        return ret;
    }
    if (again) {
        lab_event("lab.reconnect", NULL);
        if (strcmp(argv[8], "lose") == 0) {
            if ((ret = new_ticket_key(&tickets)) != 0) {
                return lab_fail("ticket key", ret);
            }
            lab_event("lab.ticket_key", NULL);
        }
        if (strcmp(argv[8], "forget") == 0 && remembered) {
            mbedtls_ssl_cache_free(&sessions);
            mbedtls_ssl_cache_init(&sessions);
            lab_event("lab.forgot", NULL);
        }
        if (strcmp(argv[13], "refuse") == 0) {
            mbedtls_ssl_conf_early_data(&conf, MBEDTLS_SSL_EARLY_DATA_DISABLED);
            lab_event("lab.no_early_data", NULL);
        }
        if (strcmp(argv[14], "-") != 0) {
            if ((ret = mbedtls_x509_crl_parse_file(&lists, argv[14])) != 0) {
                return lab_fail("lists", ret);
            }
            mbedtls_ssl_conf_ca_chain(&conf, &client_ca, &lists);
            lab_lists(&lists);
            char issuer[256];
            mbedtls_x509_dn_gets(issuer, sizeof issuer, &lists.issuer);
            lab_event("lab.lists", "issuer", issuer, NULL);
        }
        ret = answer_one(&listener, &conf);
        if (ret != 0 && strcmp(argv[8], "again") != 0) {
            return ret; /* or it has refused someone else, and its own client is served */
        }
        if (replayed) {
            lab_event("lab.reconnect", NULL);
            answer_one(&listener, &conf); /* it can't end well: that one has no keys */
        }
    }
    lab_event("lab.done", NULL);
    return 0;
}
