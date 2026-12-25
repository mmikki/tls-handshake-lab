#include "lab.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include <mbedtls/debug.h>
#include <mbedtls/error.h>
#include <mbedtls/oid.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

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

static void field(const char *key, const char *value, size_t len);
static const char *side; /* of a program that is both */

void lab_side(const char *name)
{
    side = name;
}

static void begin_at(struct timespec t, const char *event)
{
    fprintf(stderr, "{\"t\":%lld.%09ld,\"event\":", (long long)t.tv_sec, t.tv_nsec);
    put_string(event, strlen(event));
    if (side != NULL) {
        field("side", side, strlen(side));
    }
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

void lab_started(void)
{
    begin("lab.started");
    fprintf(stderr, ",\"format\":%d", LAB_FORMAT);
    const char *release = mbedtls_version_get_string();
    field("mbedtls", release, strlen(release));
    end();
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

/* Text that is put together from parts. What doesn't fit is left out. */
typedef struct {
    char text[512];
    size_t len;
} words_t;

static void add_word(words_t *w, const char *word, size_t len)
{
    int n = snprintf(w->text + w->len, sizeof w->text - w->len, "%s%.*s", w->len > 0 ? ", " : "", (int)len, word);
    if (n > 0 && (size_t)n < sizeof w->text - w->len) {
        w->len += (size_t)n;
    } else {
        w->text[w->len] = '\0';
    }
}

/* One check of one certificate: what the certificate says, what was wanted,
 * and what Mbed TLS found, by its flags. The lab checks nothing itself. */
static void one_check(struct timespec t, const char *subject, int depth, const char *check, const char *found,
                      const char *wanted, const char *result)
{
    begin_at(t, "cert.check");
    fprintf(stderr, ",\"depth\":%d", depth);
    field("subject", subject, strlen(subject));
    field("check", check, strlen(check));
    field("found", found, strlen(found));
    field("wanted", wanted, strlen(wanted));
    field("result", result, strlen(result));
    end();
}

static void check_dates(const mbedtls_x509_crt *crt, const char *subject, int depth, uint32_t flags)
{
    const mbedtls_x509_time *a = &crt->valid_from, *b = &crt->valid_to;
    char found[128], today[32];
    snprintf(found, sizeof found, "%04d-%02d-%02d %02d:%02d to %04d-%02d-%02d %02d:%02d", a->year, a->mon, a->day,
             a->hour, a->min, b->year, b->mon, b->day, b->hour, b->min);
    time_t t = time(NULL);
    struct tm utc;
    strftime(today, sizeof today, "%Y-%m-%d %H:%M", gmtime_r(&t, &utc));
    one_check(now(), subject, depth, "dates", found, today,
              (flags & MBEDTLS_X509_BADCERT_EXPIRED) != 0  ? "expired"
              : (flags & MBEDTLS_X509_BADCERT_FUTURE) != 0 ? "not valid yet"
                                                           : "good");
}

static void check_strength(const mbedtls_x509_crt *crt, const char *subject, int depth, uint32_t flags)
{
    const char *hash = "another hash";
    switch (crt->MBEDTLS_PRIVATE(sig_md)) {
    case MBEDTLS_MD_SHA256: hash = "SHA-256"; break;
    case MBEDTLS_MD_SHA384: hash = "SHA-384"; break;
    case MBEDTLS_MD_SHA512: hash = "SHA-512"; break;
    default: break;
    }
    char found[128];
    snprintf(found, sizeof found, "signed with %s and %s, for a key of %u bits",
             crt->MBEDTLS_PRIVATE(sig_pk) == MBEDTLS_PK_SIGALG_ECDSA ? "ECDSA" : "RSA", hash,
             (unsigned)mbedtls_pk_get_bitlen(&crt->pk));
    uint32_t weak = MBEDTLS_X509_BADCERT_BAD_MD | MBEDTLS_X509_BADCERT_BAD_PK | MBEDTLS_X509_BADCERT_BAD_KEY;
    one_check(now(), subject, depth, "strength", found, "SHA-256 or better, and 256 bits, or 2048 with RSA",
              (flags & weak) != 0 ? "too weak" : "good");
}

static void check_name(const mbedtls_x509_crt *crt, const char *subject, uint32_t flags)
{
    words_t names = {.len = 0};
    if (mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_SUBJECT_ALT_NAME)) {
        for (const mbedtls_x509_sequence *s = &crt->subject_alt_names; s != NULL; s = s->next) {
            if ((s->buf.tag & 0x1F) == MBEDTLS_X509_SAN_DNS_NAME) {
                add_word(&names, (const char *)s->buf.p, s->buf.len);
            }
        }
    } else { /* Mbed TLS looks for the name in the subject then */
        add_word(&names, subject, strlen(subject));
    }
    one_check(now(), subject, 0, "name", names.text, expected,
              (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) != 0 ? "another name" : "good");
}

static const mbedtls_x509_crl *revocation;

void lab_lists(const mbedtls_x509_crl *lists)
{
    revocation = lists;
}

/* Mbed TLS looks at the list of a certificate's issuer, by its name, and
 * passes over a certificate whose issuer has none. */
static void check_revocation(const mbedtls_x509_crt *crt, const char *subject, const char *issuer, int depth,
                             uint32_t flags)
{
    for (const mbedtls_x509_crl *list = revocation; list != NULL; list = list->next) {
        char whose[256] = "", number[128] = "", found[384], wanted[192];
        mbedtls_x509_dn_gets(whose, sizeof whose, &list->issuer);
        if (list->version == 0 || strcmp(whose, issuer) != 0) {
            continue;
        }
        const mbedtls_x509_time *a = &list->this_update, *b = &list->next_update;
        snprintf(found, sizeof found, "the list of %s, from %04d-%02d-%02d %02d:%02d to %04d-%02d-%02d %02d:%02d", whose,
                 a->year, a->mon, a->day, a->hour, a->min, b->year, b->mon, b->day, b->hour, b->min);
        mbedtls_x509_serial_gets(number, sizeof number, &crt->serial);
        snprintf(wanted, sizeof wanted, "looks for the number %s", number);
        one_check(now(), subject, depth, "revocation", found, wanted,
                  (flags & MBEDTLS_X509_BADCERT_REVOKED) != 0          ? "revoked"
                  : (flags & MBEDTLS_X509_BADCRL_EXPIRED) != 0         ? "list out of date"
                  : (flags & (MBEDTLS_X509_BADCRL_NOT_TRUSTED | MBEDTLS_X509_BADCRL_FUTURE | MBEDTLS_X509_BADCRL_BAD_MD |
                              MBEDTLS_X509_BADCRL_BAD_PK | MBEDTLS_X509_BADCRL_BAD_KEY)) != 0 ? "list not trusted"
                                                                                                : "good");
        return;
    }
}

/* The peer's own certificate, from the callback until its last checks. */
static struct {
    int waiting;
    struct timespec t;
    char subject[256];
    words_t uses;
    words_t key_uses; /* empty if the certificate doesn't say */
    int on_curve;
    char curve[32];
} leaf;

static void remember_leaf(const mbedtls_x509_crt *crt, const char *subject)
{
    memset(&leaf, 0, sizeof leaf);
    leaf.waiting = 1;
    leaf.t = now();
    snprintf(leaf.subject, sizeof leaf.subject, "%s", subject);
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE)) {
        add_word(&leaf.uses, "anything", 8);
    } else {
        for (const mbedtls_x509_sequence *s = &crt->ext_key_usage; s != NULL; s = s->next) {
            const char *use = MBEDTLS_OID_CMP(MBEDTLS_OID_SERVER_AUTH, &s->buf) == 0              ? "servers"
                              : MBEDTLS_OID_CMP(MBEDTLS_OID_CLIENT_AUTH, &s->buf) == 0            ? "clients"
                              : MBEDTLS_OID_CMP(MBEDTLS_OID_ANY_EXTENDED_KEY_USAGE, &s->buf) == 0 ? "any use"
                                                                                                  : "something else";
            add_word(&leaf.uses, use, strlen(use));
        }
    }
    if (mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_KEY_USAGE)) {
        static const struct {
            unsigned int bit;
            const char *name;
        } known[] = {{MBEDTLS_X509_KU_DIGITAL_SIGNATURE, "signatures"}, {MBEDTLS_X509_KU_KEY_ENCIPHERMENT, "encrypting keys"}};
        for (size_t i = 0; i < sizeof known / sizeof known[0]; i++) {
            if (mbedtls_x509_crt_check_key_usage(crt, known[i].bit) == 0) {
                add_word(&leaf.key_uses, known[i].name, strlen(known[i].name));
            }
        }
        if (leaf.key_uses.len == 0) {
            add_word(&leaf.key_uses, "something else", 14);
        }
    }
    leaf.on_curve = PSA_KEY_TYPE_IS_ECC(mbedtls_pk_get_key_type(&crt->pk));
    snprintf(leaf.curve, sizeof leaf.curve, "secp%ur1", (unsigned)mbedtls_pk_get_bitlen(&crt->pk));
}

/* What Mbed TLS checks of the peer's certificate after the callback. */
static void last_checks(const mbedtls_ssl_context *ssl)
{
    if (!leaf.waiting) {
        return;
    }
    leaf.waiting = 0;
    uint32_t flags = mbedtls_ssl_get_verify_result(ssl);
    if (leaf.on_curve && mbedtls_ssl_get_version_number(ssl) == MBEDTLS_SSL_VERSION_TLS1_2) {
        one_check(leaf.t, leaf.subject, 0, "curve", leaf.curve, "one of its groups",
                  (flags & MBEDTLS_X509_BADCERT_BAD_KEY) != 0 ? "not among them" : "good");
    }
    if (leaf.key_uses.len != 0) {
        one_check(leaf.t, leaf.subject, 0, "key use", leaf.key_uses.text, "signatures",
                  (flags & MBEDTLS_X509_BADCERT_KEY_USAGE) != 0 ? "another use" : "good");
    }
    one_check(leaf.t, leaf.subject, 0, "use", leaf.uses.text, expecting ? "servers" : "clients",
              (flags & MBEDTLS_X509_BADCERT_EXT_KEY_USAGE) != 0 ? "another use" : "good");
}

static int on_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    (void)ctx;
    static int below; /* the depth before this one: a chain comes from the top down to 0 */
    int top = below == 0;
    below = depth;
    char subject[256] = "", issuer[256] = "", why[512] = "";
    mbedtls_x509_dn_gets(subject, sizeof subject, &crt->subject);
    mbedtls_x509_dn_gets(issuer, sizeof issuer, &crt->issuer);
    if (*flags != 0) {
        mbedtls_x509_crt_verify_info(why, sizeof why, "", *flags);
    }
    check_dates(crt, subject, depth, *flags);
    if (!top || (*flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0) { /* of one that is trusted, only the dates matter */
        check_strength(crt, subject, depth, *flags);
    }
    if (!top) { /* the top one is trusted itself, or its issuer wasn't found */
        check_revocation(crt, subject, issuer, depth, *flags);
    }
    if (depth == 0 && expected != NULL) {
        check_name(crt, subject, *flags);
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
    if (depth == 0) {
        remember_leaf(crt, subject);
    }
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

static void put_ids(const char *key, const uint16_t *ids)
{
    fprintf(stderr, ",\"%s\":[", key);
    for (size_t i = 0; ids != NULL && ids[i] != 0; i++) {
        fprintf(stderr, "%s%u", i > 0 ? "," : "", ids[i]);
    }
    putc(']', stderr);
}

/* What this side takes, from Mbed TLS's own settings, in its order. */
static void settings(const mbedtls_ssl_config *conf)
{
    begin("tls.settings");
    fprintf(stderr, ",\"versions\":[");
    const char *comma = "";
    for (int v = conf->MBEDTLS_PRIVATE(max_tls_version); v >= (int)conf->MBEDTLS_PRIVATE(min_tls_version); v--) {
        fprintf(stderr, "%s%d", comma, v);
        comma = ",";
    }
    fputs("],\"cipher_suites\":[", stderr);
    const int *suites = conf->MBEDTLS_PRIVATE(ciphersuite_list);
    for (size_t i = 0; suites != NULL && suites[i] != 0; i++) {
        fprintf(stderr, "%s%d", i > 0 ? "," : "", suites[i]);
    }
    putc(']', stderr);
    put_ids("groups", conf->MBEDTLS_PRIVATE(group_list));
    put_ids("signature_algorithms", conf->MBEDTLS_PRIVATE(sig_algs));
    fputs(",\"alpn\":[", stderr);
    const char *const *alpn = conf->MBEDTLS_PRIVATE(alpn_list);
    for (size_t i = 0; alpn != NULL && alpn[i] != NULL; i++) {
        fputs(i > 0 ? "," : "", stderr);
        put_string(alpn[i], strlen(alpn[i]));
    }
    putc(']', stderr);
    end();
}

void lab_observe_conf(mbedtls_ssl_config *conf, int debug_level)
{
    settings(conf);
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

/* Mbed TLS's own name for a state. The library has this for its debug
 * output, and declares it in a header that it doesn't install. */
extern const char *mbedtls_ssl_states_str(mbedtls_ssl_states state);

static const char *state_name(int state)
{
    const char *name = mbedtls_ssl_states_str((mbedtls_ssl_states)state);
    const char *prefix = "MBEDTLS_SSL_";
    return strncmp(name, prefix, strlen(prefix)) == 0 ? name + strlen(prefix) : name;
}

static const char *early_text;
static void (*take_early)(const char *text);

void lab_early_send(const char *text)
{
    early_text = text;
}

void lab_early_take(void (*take)(const char *text))
{
    take_early = take;
}

/* The client's hello is out. Mbed TLS goes on just as far as it must, to where
 * it can encrypt early data. It writes none if the hello didn't announce any. */
static int send_early(mbedtls_ssl_context *ssl)
{
    int before = ssl->MBEDTLS_PRIVATE(state);
    int ret = mbedtls_ssl_write_early_data(ssl, (const unsigned char *)early_text, strlen(early_text));
    int after = ssl->MBEDTLS_PRIVATE(state);
    if (after != before) {
        lab_event("tls.state", "left", state_name(before), "entered", state_name(after), NULL);
    }
    if (ret == MBEDTLS_ERR_SSL_CANNOT_WRITE_EARLY_DATA) {
        return 0;
    }
    if (ret >= 0) {
        lab_event("app.request", "text", early_text, "early", "yes", NULL);
    }
    return ret < 0 ? ret : 0;
}

static int read_early(mbedtls_ssl_context *ssl)
{
    unsigned char text[256];
    int ret = mbedtls_ssl_read_early_data(ssl, text, sizeof text - 1);
    if (ret < 0) {
        return ret;
    }
    text[ret] = '\0';
    lab_event("app.request", "text", (const char *)text, "early", "yes", NULL);
    if (take_early != NULL) {
        take_early((const char *)text);
    }
    return 0;
}

int lab_handshake(mbedtls_ssl_context *ssl)
{
    int hello_sent = 0;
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
        last_checks(ssl);
        if (ret == 0 && expecting && !has_psk && before == MBEDTLS_SSL_SERVER_CERTIFICATE && after != before) {
            if ((mbedtls_ssl_get_verify_result(ssl) & MBEDTLS_X509_BADCERT_SKIP_VERIFY) != 0) {
                lab_event("cert.unchecked", "skipped", "everything", NULL);
            } else if (expected == NULL) {
                lab_event("cert.unchecked", "skipped", "name", NULL);
            }
        }
        if (after != before) {
            lab_event("tls.state", "left", state_name(before), "entered", state_name(after), NULL);
        }
        if (ret == MBEDTLS_ERR_SSL_RECEIVED_EARLY_DATA) {
            ret = read_early(ssl);
        } else if (ret == 0 && before == MBEDTLS_SSL_CLIENT_HELLO && after != before && !hello_sent) {
            hello_sent = 1; /* one after a HelloRetryRequest has no early data */
            if (expecting && early_text != NULL) {
                ret = send_early(ssl);
            }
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
    static struct sides {
        uint16_t suites[MAX_IDS + 1], groups[MAX_IDS + 1];
        int wide[MAX_IDS + 1]; /* as mbedtls_ssl_conf_ciphersuites wants them */
    } sides[2], *next = sides;
    struct sides *own = next;
    if (own == sides + 2) {
        fprintf(stderr, "there are only two sides\n");
        return -1;
    }
    if (strcmp(suites, "-") != 0) {
        if (numbers(suites, own->suites) != 0) {
            return -1;
        }
        for (size_t i = 0; i <= MAX_IDS; i++) {
            own->wide[i] = own->suites[i];
        }
        mbedtls_ssl_conf_ciphersuites(conf, own->wide);
    }
    if (strcmp(groups, "-") != 0) {
        if (numbers(groups, own->groups) != 0) {
            return -1;
        }
        mbedtls_ssl_conf_groups(conf, own->groups);
    }
    next++;
    return 0;
}

int lab_read_psk(const char *path, lab_psk *psk)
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
    has_psk = 1;
    lab_event("lab.psk", "identity", psk->identity, "key", hex, NULL);
    return 0;
}

void lab_set_fresh(mbedtls_ssl_config *conf, const char *fresh)
{
    mbedtls_ssl_conf_tls13_key_exchange_modes(conf, strcmp(fresh, "without") == 0 ? MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK
                                                                                     : MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL);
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

/* Mbed TLS's server doesn't send a certificate that says it isn't for servers,
 * as the client would refuse it. To show the client's check, this makes the
 * server overlook it, as a less careful one would: it forgets, in its own
 * parsed copy, that the certificate has such a limit. What is sent is the
 * certificate as it was issued, and the client's check is Mbed TLS's own. */
void lab_overlook_usage(mbedtls_x509_crt *crt)
{
    crt->MBEDTLS_PRIVATE(ext_types) &= ~MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE;
}

int lab_fail(const char *what, int ret)
{
    char text[160] = "", code[16];
    if (ret == PSA_ERROR_INVALID_SIGNATURE) { // one of PSA's, for which mbedtls_strerror has no words
        snprintf(text, sizeof text, "PSA - The signature doesn't fit");
    } else {
        mbedtls_strerror(ret, text, sizeof text);
    }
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
