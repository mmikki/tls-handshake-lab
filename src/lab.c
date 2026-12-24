#include "lab.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include <mbedtls/debug.h>
#include <mbedtls/error.h>
#include <mbedtls/x509_crt.h>

static void put_string(const char *s, size_t len)
{
    putc('"', stderr);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            fprintf(stderr, "\\%c", c);
        } else if (c < 0x20 || c >= 0x7F) {
            fprintf(stderr, "\\u%04x", c);
        } else {
            putc(c, stderr);
        }
    }
    putc('"', stderr);
}

static void begin_at(struct timespec t, const char *event)
{
    fprintf(stderr, "{\"t\":%lld.%09ld,\"event\":", (long long)t.tv_sec, t.tv_nsec);
    put_string(event, strlen(event));
}

static struct timespec now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t); /* one clock for both containers */
    return t;
}

static void begin(const char *event)
{
    begin_at(now(), event);
}

static void field(const char *key, const char *value, size_t len)
{
    putc(',', stderr);
    put_string(key, strlen(key));
    putc(':', stderr);
    put_string(value, len);
}

static void end(void)
{
    fputs("}\n", stderr);
}

void lab_event(const char *event, ...)
{
    va_list args;
    va_start(args, event);
    begin(event);
    for (const char *key; (key = va_arg(args, const char *)) != NULL;) {
        const char *value = va_arg(args, const char *);
        field(key, value, strlen(value));
    }
    end();
    va_end(args);
}

static struct timespec found_unfit; /* when Mbed TLS last said that a certificate is */

static void on_debug(void *ctx, int level, const char *file, int line, const char *text)
{
    (void)ctx;
    const char *slash = strrchr(file, '/');
    size_t len = strlen(text);
    while (len > 0 && text[len - 1] == '\n') {
        len--;
    }
    if (strncmp(text, "bad certificate (", 17) == 0) {
        found_unfit = now();
    }
    begin("mbedtls.debug");
    fprintf(stderr, ",\"level\":%d,\"line\":%d", level, line);
    file = slash != NULL ? slash + 1 : file;
    field("file", file, strlen(file));
    field("text", text, len);
    end();
}

static int expecting; /* a client: has lab_expect been called? */
static const char *expected;
static int has_psk; /* there is no certificate to check */

void lab_expect(const char *name)
{
    expecting = 1;
    expected = name;
}

static int on_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    (void)ctx;
    char subject[256] = "", issuer[256] = "", why[512] = "";
    mbedtls_x509_dn_gets(subject, sizeof subject, &crt->subject);
    mbedtls_x509_dn_gets(issuer, sizeof issuer, &crt->issuer);
    if (*flags != 0) {
        mbedtls_x509_crt_verify_info(why, sizeof why, "", *flags);
    }
    begin("cert.checked");
    fprintf(stderr, ",\"depth\":%d,\"flags\":%lu", depth, (unsigned long)*flags);
    field("subject", subject, strlen(subject));
    field("issuer", issuer, strlen(issuer));
    field("problems", why, strlen(why));
    if (depth == 0 && expecting) {
        field("expected", expected != NULL ? expected : "", expected != NULL ? strlen(expected) : 0);
    }
    end();
    return 0;
}

#if defined(MBEDTLS_LAB_EVENTS)
/* From patches/0001: no header has it, as it isn't Mbed TLS's. */
extern void (*mbedtls_lab_issuer_cb)(const mbedtls_x509_crt *child, const mbedtls_x509_crt *candidate, int trusted,
                                     const char *result);

static void on_issuer(const mbedtls_x509_crt *child, const mbedtls_x509_crt *candidate, int trusted,
                      const char *result)
{
    char subject[256] = "", issuer[256] = "", tried[256] = "";
    mbedtls_x509_dn_gets(subject, sizeof subject, &child->subject);
    mbedtls_x509_dn_gets(issuer, sizeof issuer, &child->issuer);
    if (candidate != NULL) {
        mbedtls_x509_dn_gets(tried, sizeof tried, &candidate->subject);
    }
    lab_event("cert.issuer", "subject", subject, "issuer", issuer, "candidate", tried, "source",
              candidate == NULL ? "" : trusted ? "trusted" : "sent", "result", result, NULL);
}
#endif

static const char *secret_name(mbedtls_ssl_key_export_type type)
{
    /* The names Wireshark reads (SSLKEYLOGFILE), for RUN-5. */
    switch (type) {
    case MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET: return "CLIENT_RANDOM";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_EARLY_SECRET: return "CLIENT_EARLY_TRAFFIC_SECRET";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_EARLY_EXPORTER_SECRET: return "EARLY_EXPORTER_SECRET";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_HANDSHAKE_TRAFFIC_SECRET: return "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_HANDSHAKE_TRAFFIC_SECRET: return "SERVER_HANDSHAKE_TRAFFIC_SECRET";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_APPLICATION_TRAFFIC_SECRET: return "CLIENT_TRAFFIC_SECRET_0";
    case MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_APPLICATION_TRAFFIC_SECRET: return "SERVER_TRAFFIC_SECRET_0";
    default: return "UNKNOWN";
    }
}

static void put_hex(const char *key, const unsigned char *data, size_t len)
{
    fprintf(stderr, ",\"%s\":\"", key);
    for (size_t i = 0; i < len; i++) {
        fprintf(stderr, "%02x", data[i]);
    }
    putc('"', stderr);
}

static void on_key(void *ctx, mbedtls_ssl_key_export_type type, const unsigned char *secret, size_t len,
                   const unsigned char client_random[32], const unsigned char server_random[32],
                   mbedtls_tls_prf_types prf)
{
    (void)ctx;
    (void)server_random;
    (void)prf;
    const char *name = secret_name(type);
    begin("tls.secret");
    field("name", name, strlen(name));
    put_hex("client_random", client_random, 32);
    put_hex("secret", secret, len);
    end();
}

void lab_observe_conf(mbedtls_ssl_config *conf, int debug_level)
{
    mbedtls_debug_set_threshold(debug_level);
    mbedtls_ssl_conf_dbg(conf, on_debug, NULL);
    mbedtls_ssl_conf_verify(conf, on_verify, NULL);
#if defined(MBEDTLS_LAB_EVENTS)
    mbedtls_lab_issuer_cb = on_issuer;
#endif
}

void lab_observe_ssl(mbedtls_ssl_context *ssl)
{
    mbedtls_ssl_set_export_keys_cb(ssl, on_key, NULL);
}

/* The checks of what a certificate is for come after the verify callback. They
 * are reported when the handshake is over, with the time they were made. */
static void late_problems(const mbedtls_ssl_context *ssl)
{
    uint32_t flags = mbedtls_ssl_get_verify_result(ssl);
    if (flags == (uint32_t)-1) {
        return; /* no certificate was checked */
    }
    flags &= MBEDTLS_X509_BADCERT_KEY_USAGE | MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | MBEDTLS_X509_BADCERT_BAD_KEY;
    if (flags != 0) {
        char why[512] = "";
        mbedtls_x509_crt_verify_info(why, sizeof why, "", flags);
        begin_at(found_unfit.tv_sec != 0 ? found_unfit : now(), "cert.unfit");
        fprintf(stderr, ",\"flags\":%lu", (unsigned long)flags);
        field("problems", why, strlen(why));
        end();
    }
}

int lab_handshake(mbedtls_ssl_context *ssl)
{
    while (!mbedtls_ssl_is_handshake_over(ssl)) {
        int before = ssl->MBEDTLS_PRIVATE(state);
        int ret = 0;
        if (expecting && before == MBEDTLS_SSL_SERVER_CERTIFICATE) {
            ret = mbedtls_ssl_set_hostname(ssl, expected);
        }
        if (ret == 0) {
            ret = mbedtls_ssl_handshake_step(ssl);
        }
        int after = ssl->MBEDTLS_PRIVATE(state);
        if (ret == 0 && expecting && !has_psk && before == MBEDTLS_SSL_SERVER_CERTIFICATE && after != before) {
            if ((mbedtls_ssl_get_verify_result(ssl) & MBEDTLS_X509_BADCERT_SKIP_VERIFY) != 0) {
                lab_event("cert.unchecked", "skipped", "everything", NULL);
            } else if (expected == NULL) {
                lab_event("cert.unchecked", "skipped", "name", NULL);
            }
        }
        if (after != before) {
            begin("tls.state");
            fprintf(stderr, ",\"left\":%d,\"entered\":%d", before, after);
            end();
        }
        if (ret != 0 && ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            late_problems(ssl);
            return ret;
        }
    }
    late_problems(ssl);
    const char *alpn = mbedtls_ssl_get_alpn_protocol(ssl);
    lab_event("tls.connected", "version", mbedtls_ssl_get_version(ssl), "cipher_suite",
              mbedtls_ssl_get_ciphersuite(ssl), "alpn", alpn != NULL ? alpn : "", NULL);
    return 0;
}

int lab_set_version(mbedtls_ssl_config *conf, const char *version)
{
    int both = strcmp(version, "1.3,1.2") == 0;
    if (!both && strcmp(version, "1.3") != 0 && strcmp(version, "1.2") != 0) {
        fprintf(stderr, "the TLS version is 1.2, 1.3, or 1.3,1.2 for both\n");
        return -1;
    }
    int old = strcmp(version, "1.2") == 0;
    mbedtls_ssl_conf_min_tls_version(conf, both || old ? MBEDTLS_SSL_VERSION_TLS1_2 : MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(conf, old ? MBEDTLS_SSL_VERSION_TLS1_2 : MBEDTLS_SSL_VERSION_TLS1_3);
    return 0;
}

#define MAX_IDS 16

/* Reads "4865,4867" into ids, and 0 after the last. */
static int numbers(const char *text, uint16_t ids[MAX_IDS + 1])
{
    size_t n = 0;
    for (;;) {
        char *after;
        unsigned long id = strtoul(text, &after, 10);
        if (after == text || id == 0 || id > 0xFFFF || n == MAX_IDS || (*after != ',' && *after != '\0')) {
            fprintf(stderr, "suites and groups are numbers with commas between\n");
            return -1;
        }
        ids[n++] = (uint16_t)id;
        if (*after == '\0') {
            ids[n] = 0;
            return 0;
        }
        text = after + 1;
    }
}

int lab_set_suites_and_groups(mbedtls_ssl_config *conf, const char *suites, const char *groups)
{
    static uint16_t suite_ids[MAX_IDS + 1], group_ids[MAX_IDS + 1];
    static int wide[MAX_IDS + 1]; /* as mbedtls_ssl_conf_ciphersuites wants them */
    if (strcmp(suites, "-") != 0) {
        if (numbers(suites, suite_ids) != 0) {
            return -1;
        }
        for (size_t i = 0; i <= MAX_IDS; i++) {
            wide[i] = suite_ids[i];
        }
        mbedtls_ssl_conf_ciphersuites(conf, wide);
    }
    if (strcmp(groups, "-") != 0) {
        if (numbers(groups, group_ids) != 0) {
            return -1;
        }
        mbedtls_ssl_conf_groups(conf, group_ids);
    }
    return 0;
}

int lab_read_psk(const char *path, lab_psk *psk, mbedtls_ssl_config *conf)
{
    char hex[2 * sizeof psk->key + 1];
    FILE *f = fopen(path, "r");
    int found = f != NULL && fscanf(f, "%32[^:]:%64[0-9a-f]", psk->identity, hex) == 2 && strlen(hex) == sizeof hex - 1;
    if (f != NULL) {
        fclose(f);
    }
    if (!found) {
        fprintf(stderr, "%s has no pre-shared key\n", path);
        return -1;
    }
    for (size_t i = 0; i < sizeof psk->key; i++) {
        unsigned int byte = 0;
        sscanf(hex + 2 * i, "%2x", &byte);
        psk->key[i] = (unsigned char)byte;
    }
    mbedtls_ssl_conf_tls13_key_exchange_modes(conf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL);
    has_psk = 1;
    lab_event("lab.psk", "identity", psk->identity, "key", hex, NULL);
    return 0;
}

void lab_split(char *text, const char *list[LAB_MAX_ALPN + 1])
{
    size_t n = 0;
    char *save = NULL;
    for (char *p = strtok_r(text, ",", &save); p != NULL && n < LAB_MAX_ALPN; p = strtok_r(NULL, ",", &save)) {
        list[n++] = p;
    }
    list[n] = NULL;
}

int lab_fail(const char *what, int ret)
{
    char text[160] = "", code[16];
    mbedtls_strerror(ret, text, sizeof text);
    snprintf(code, sizeof code, "-0x%04X", (unsigned)-ret);
    lab_event("lab.failed", "what", what, "code", code, "error", text, NULL);
    return 1;
}

void lab_close(mbedtls_net_context *conn)
{
    unsigned char rest[512];
    shutdown(conn->fd, SHUT_WR);
    while (mbedtls_net_recv_timeout(conn, rest, sizeof rest, 1000) > 0) {
    }
    mbedtls_net_free(conn);
}
