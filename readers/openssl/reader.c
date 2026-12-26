/* OpenSSL reader: loads one key or certificate, uses it once, and answers with one line of JSON.
 *
 * Request:  4-byte big-endian length, 1 kind byte, then the file.
 *   kind & 0x0f:  0 = which library are you, 1 = private key, 2 = public key, 3 = certificate
 *   kind & 0xf0:  0x00 = default settings, 0x10 = prefer_seed=no, 0x20 = retain_seed=no
 * Every connection gets its own process, so a crash ends one answer and not the reader.
 */
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#define SETTINGS 3
static const char *SETTING_FILE[SETTINGS] = {"/etc/reader/default.cnf", "/etc/reader/prefer_seed_no.cnf", "/etc/reader/retain_seed_no.cnf"};
static OSSL_LIB_CTX *LIB[SETTINGS];
static const unsigned char MSG[] = "pqc-key-conformance";

struct answer { const char *verdict, *step; char alg[32], fp[65], error[600]; int pair; long rest; };

static void library_error(struct answer *a)
{
    unsigned long e;
    const char *data = NULL;
    int flags = 0;
    size_t n = 0;
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0 && n < sizeof(a->error) - 260) {
        const char *lib = ERR_lib_error_string(e), *why = ERR_reason_error_string(e);
        int more = (flags & ERR_TXT_STRING) && data && *data;
        n += snprintf(a->error + n, sizeof(a->error) - n, "%s%s: %s%s%.150s", n ? "; " : "", lib ? lib : "?", why ? why : "?", more ? ": " : "", more ? data : "");
    }
}

static int refuse(struct answer *a, const char *step)
{
    a->verdict = "reject";
    a->step = step;
    library_error(a);
    return 0;
}

static int fingerprint(EVP_PKEY *key, struct answer *a, unsigned char *raw, size_t *len)
{
    unsigned char md[32];
    unsigned int mdlen = sizeof(md);
    const char *name = EVP_PKEY_get0_type_name(key);
    snprintf(a->alg, sizeof(a->alg), "%s", name ? name : "?");
    if (!EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, raw, 4096, len)) return 0;
    if (!EVP_Digest(raw, *len, md, &mdlen, EVP_sha256(), NULL)) return 0;
    for (int i = 0; i < 32; i++) sprintf(a->fp + 2 * i, "%02x", md[i]);
    return 1;
}

/* Use the key once. "priv" may be NULL, when there is only a public key. */
static int use(OSSL_LIB_CTX *lib, EVP_PKEY *priv, EVP_PKEY *shown, struct answer *a)
{
    unsigned char raw[4096], buf[8192], s1[64], s2[64];
    size_t rawlen = 0, buflen = sizeof(buf), l1 = sizeof(s1), l2 = sizeof(s2);
    int ok = 0;
    if (!fingerprint(shown, a, raw, &rawlen)) return refuse(a, "use");
    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(lib, a->alg, NULL, raw, rawlen);
    if (!pub) return refuse(a, "use");
    if (strncmp(a->alg, "ML-KEM", 6) == 0) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(lib, pub, NULL);
        ok = c && EVP_PKEY_encapsulate_init(c, NULL) > 0 && EVP_PKEY_encapsulate(c, buf, &buflen, s1, &l1) > 0;
        EVP_PKEY_CTX_free(c);
        if (ok && priv) {
            c = EVP_PKEY_CTX_new_from_pkey(lib, priv, NULL);
            ok = c && EVP_PKEY_decapsulate_init(c, NULL) > 0 && EVP_PKEY_decapsulate(c, s2, &l2, buf, buflen) > 0;
            EVP_PKEY_CTX_free(c);
            if (ok) a->pair = l1 == l2 && memcmp(s1, s2, l1) == 0;
        }
    } else if (strncmp(a->alg, "ML-DSA", 6) == 0) {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        if (priv) {
            ok = EVP_DigestSignInit_ex(m, NULL, NULL, lib, NULL, priv, NULL) > 0
                 && EVP_DigestSign(m, buf, &buflen, MSG, sizeof(MSG) - 1) > 0;
            EVP_MD_CTX_free(m);
            m = EVP_MD_CTX_new();
        } else {                                     /* no private key: ask about a signature of zeros */
            memset(buf, 0, sizeof(buf));
            buflen = strcmp(a->alg, "ML-DSA-44") == 0 ? 2420 : strcmp(a->alg, "ML-DSA-65") == 0 ? 3309 : 4627;
            ok = 1;
        }
        if (ok) {
            ok = EVP_DigestVerifyInit_ex(m, NULL, NULL, lib, NULL, pub, NULL) > 0;
            int good = ok && EVP_DigestVerify(m, buf, buflen, MSG, sizeof(MSG) - 1) == 1;
            ERR_clear_error();
            if (priv) a->pair = good;
            else if (good) { a->verdict = "accept"; snprintf(a->error, sizeof(a->error), "a signature of zeros was accepted"); }
        }
        EVP_MD_CTX_free(m);
    } else {
        a->verdict = "unsupported";
        a->step = "use";
        EVP_PKEY_free(pub);
        return 0;
    }
    EVP_PKEY_free(pub);
    return ok ? 1 : refuse(a, "use");
}

static void judge(int setting, int kind, const unsigned char *data, size_t len, struct answer *a)
{
    OSSL_LIB_CTX *lib = LIB[setting];
    const unsigned char *p = data;
    size_t left = len;
    ERR_clear_error();
    if (kind == 1 || kind == 2) {
        EVP_PKEY *key = NULL;
        OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(&key, "DER", kind == 1 ? "PrivateKeyInfo" : "SubjectPublicKeyInfo", NULL,
                                                            kind == 1 ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, lib, NULL);
        int ok = d && OSSL_DECODER_from_data(d, &p, &left) && key;
        OSSL_DECODER_CTX_free(d);
        if (!ok) { refuse(a, "load"); EVP_PKEY_free(key); return; }
        a->rest = (long)left;
        if (use(lib, kind == 1 ? key : NULL, key, a)) { a->verdict = "accept"; a->step = "done"; }
        EVP_PKEY_free(key);
        return;
    }
    X509 *x = X509_new_ex(lib, NULL);
    X509 *got = d2i_X509(&x, &p, (long)len);
    if (!got) { refuse(a, "load"); return; }        /* on failure d2i has already freed x */
    a->rest = (long)(len - (size_t)(p - data));
    EVP_PKEY *key = X509_get0_pubkey(x);
    if (!key) { refuse(a, "load"); X509_free(x); return; }
    if (use(lib, NULL, key, a)) {
        if (strncmp(a->alg, "ML-DSA", 6) == 0) {    /* self-signed: check its own signature */
            ERR_clear_error();
            if (X509_verify(x, key) != 1) { refuse(a, "use"); X509_free(x); return; }
            a->pair = 1;
        }
        a->verdict = "accept";
        a->step = "done";
    }
    X509_free(x);
}

static int read_all(int fd, unsigned char *b, size_t n)
{
    while (n) {
        ssize_t r = read(fd, b, n);
        if (r <= 0) return 0;
        b += r;
        n -= (size_t)r;
    }
    return 1;
}

static void serve(int fd)
{
    unsigned char head[5];
    while (read_all(fd, head, 5)) {
        size_t len = ((size_t)head[0] << 24) | (head[1] << 16) | (head[2] << 8) | head[3];
        if (len > 1 << 20) return;
        unsigned char *data = malloc(len ? len : 1);          /* exact size, so a read past the end can be noticed */
        if (!read_all(fd, data, len)) return;
        struct answer a;
        memset(&a, 0, sizeof(a));
        a.verdict = "reject"; a.step = "load"; a.pair = -1; a.rest = 0;
        char out[1200];
        int setting = head[4] >> 4;
        if ((head[4] & 15) == 0 || setting >= SETTINGS)
            snprintf(out, sizeof(out), "{\"library\":\"OpenSSL\",\"version\":\"%s\"}\n", OpenSSL_version(OPENSSL_VERSION_STRING));
        else {
            judge(setting, head[4] & 15, data, len, &a);
            for (char *c = a.error; *c; c++) if (*c == '"' || *c == '\\' || (unsigned char)*c < 32) *c = '\'';
            snprintf(out, sizeof(out), "{\"verdict\":\"%s\",\"step\":\"%s\",\"alg\":\"%s\",\"fp\":\"%s\",\"pair\":%s,\"rest\":%ld,\"error\":\"%s\"}\n",
                     a.verdict, a.step, a.alg, a.fp, a.pair < 0 ? "null" : a.pair ? "true" : "false", a.rest, a.error);
        }
        free(data);
        if (write(fd, out, strlen(out)) < 0) return;
    }
}

int main(void)
{
    for (int i = 0; i < SETTINGS; i++) {
        LIB[i] = OSSL_LIB_CTX_new();
        if (!LIB[i] || !OSSL_LIB_CTX_load_config(LIB[i], SETTING_FILE[i])) { ERR_print_errors_fp(stderr); return 1; }
    }
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    int s = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(7000), .sin_addr.s_addr = INADDR_ANY};
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(s, (struct sockaddr *)&at, sizeof(at)) || listen(s, 16)) { perror("listen"); return 1; }
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        if (fork() == 0) { close(s); serve(c); _exit(0); }
        close(c);
    }
}
