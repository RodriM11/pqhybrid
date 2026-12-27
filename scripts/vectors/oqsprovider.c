/* SPDX-License-Identifier: Apache-2.0 */

/* Writes the oqs-provider test vectors of the oqsprovider constructions
 * (docs/constructions/kem/oqsprovider.md, docs/constructions/sig/oqsprovider.md): keys,
 * ciphertexts, shared secrets and signatures that oqs-provider itself produces, read through
 * OpenSSL's key parameters (OSSL_PKEY_PARAM_PUB_KEY and OSSL_PKEY_PARAM_PRIV_KEY, the forms
 * oqs-provider stores). tests/hybrid/test_kem_vectors.c and test_sig_vectors.c check pqhybrid
 * against them.
 *
 * For each hybrid KEM: three key pairs, each with one encapsulation (pk, sk, ct, ss). For each
 * hybrid signature: two key pairs, each signing a message with an empty context and, if the PQ
 * scheme takes contexts, with a 16-byte one (pk, sk, msg, ctx, sig). The context is set with
 * EVP_PKEY_CTX_set_params() after the signing operation starts: oqs-provider does not apply
 * parameters passed to the init functions.
 *
 * It needs an OpenSSL 3.5 with oqs-provider. Build and run, from the repository root:
 *
 *   cc -O1 -I<openssl>/include scripts/vectors/oqsprovider.c -L<openssl>/lib -lcrypto \
 *      -o oqsprovider-vectors
 *   LD_LIBRARY_PATH=<openssl>/lib:<liboqs>/lib ./oqsprovider-vectors <oqs-provider lib dir> \
 *      "<oqs-provider version and commit>" "<liboqs version>" tests/vectors
 *
 * It writes tests/vectors/kem/oqsprovider/<algorithm>.rsp and sig/oqsprovider/<algorithm>.rsp,
 * the algorithm in lower case. Existing files are replaced. */

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#define BUF_LEN (1 << 20)

/* The oqs-provider algorithms whose components pqhybrid has, with whether the PQ signature takes
 * a context string. */
static const char *const kems[] = {
    "SecP256r1MLKEM512", "x25519_mlkem512", "p384_mlkem768", "x448_mlkem768",    "p256_hqc1",
    "x25519_hqc1",       "p384_hqc3",       "x448_hqc3",     "p384_frodo976aes", "x448_frodo976aes",
};
static const struct {
    const char *name;
    int ctx;
} sigs[] = {
    {"p384_mldsa65", 1},           {"p384_mayo3", 0},         {"p384_snova3k", 0},
    {"p384_qruov3q31l10shake", 0}, {"p384_sqisignp50027", 0},
};

static unsigned char pub[BUF_LEN], priv[BUF_LEN], ct[BUF_LEN], ss[BUF_LEN], sig[BUF_LEN];
static const char *provider_version, *liboqs_version, *out_dir;

/**
 * Writes one hex line.
 *
 * @param f the file
 * @param key the field name
 * @param p the bytes
 * @param len their length
 */
static void hex_line(FILE *f, const char *key, const unsigned char *p, size_t len) {
    fprintf(f, "%s = ", key);
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%02x", p[i]);
    }
    fputc('\n', f);
}

/**
 * Opens a vector file and writes its header.
 *
 * @param kind "kem" or "sig"
 * @param name the algorithm
 * @param what what each vector holds, for the header
 * @return The file, or NULL if it cannot be created (reported).
 */
static FILE *open_file(const char *kind, const char *name, const char *what) {
    char path[512], lower[128];
    FILE *f;
    size_t i;

    for (i = 0; name[i] != '\0' && i + 1 < sizeof(lower); i++) {
        lower[i] = (char)(name[i] >= 'A' && name[i] <= 'Z' ? name[i] - 'A' + 'a' : name[i]);
    }
    lower[i] = '\0';
    snprintf(path, sizeof(path), "%s/%s/oqsprovider", out_dir, kind);
    mkdir(path, 0755);
    snprintf(path, sizeof(path), "%s/%s/oqsprovider/%s.rsp", out_dir, kind, lower);
    f = fopen(path, "w");
    if (f == NULL) {
        fprintf(stderr, "%s: cannot write\n", path);
        return NULL;
    }
    fprintf(
        f,
        "# SPDX-License-Identifier: Apache-2.0\n"
        "# oqs-provider test vectors, written by scripts/vectors/oqsprovider.c. Do not edit.\n"
        "# source: oqs-provider %s, liboqs %s, %s\n"
        "# %s, as oqs-provider stores them (OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY)\n"
        "\nalgorithm = %s\n",
        provider_version, liboqs_version, OpenSSL_version(OPENSSL_VERSION), what, name);
    printf("%s\n", path);
    return f;
}

/**
 * Generates an oqs-provider key pair and reads both stored keys.
 *
 * @param name the algorithm
 * @param[out] key the key object, to be freed with EVP_PKEY_free()
 * @param[out] publen length of pub
 * @param[out] privlen length of priv
 * @return 1 on success, 0 otherwise (reported).
 */
static int keypair(const char *name, EVP_PKEY **key, size_t *publen, size_t *privlen) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, "provider=oqsprovider");
    int ok =
        c != NULL && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, key) > 0 &&
        EVP_PKEY_get_octet_string_param(*key, OSSL_PKEY_PARAM_PUB_KEY, pub, BUF_LEN, publen) &&
        EVP_PKEY_get_octet_string_param(*key, OSSL_PKEY_PARAM_PRIV_KEY, priv, BUF_LEN, privlen);

    EVP_PKEY_CTX_free(c);
    if (!ok) {
        fprintf(stderr, "%s: key generation failed\n", name);
    }
    return ok;
}

/**
 * Writes the vector file of a hybrid KEM.
 *
 * @param name the algorithm
 * @return 1 on success, 0 otherwise (reported).
 */
static int kem_file(const char *name) {
    FILE *f = open_file("kem", name, "three key pairs, each with one encapsulation; keys");
    int ok = f != NULL;

    for (int i = 0; ok && i < 3; i++) {
        EVP_PKEY *key = NULL;
        EVP_PKEY_CTX *c = NULL;
        size_t publen = 0, privlen = 0, ctlen = BUF_LEN, sslen = BUF_LEN;

        ok = keypair(name, &key, &publen, &privlen) &&
             (c = EVP_PKEY_CTX_new_from_pkey(NULL, key, "provider=oqsprovider")) != NULL &&
             EVP_PKEY_encapsulate_init(c, NULL) > 0 &&
             EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) > 0;
        if (ok) {
            fprintf(f, "\ntcId = %d\n", i);
            hex_line(f, "pk", pub, publen);
            hex_line(f, "sk", priv, privlen);
            hex_line(f, "ct", ct, ctlen);
            hex_line(f, "ss", ss, sslen);
        } else {
            fprintf(stderr, "%s: encapsulation failed\n", name);
        }
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(key);
    }
    if (f != NULL) {
        fclose(f);
    }
    return ok;
}

/**
 * Signs a message with oqs-provider.
 *
 * @param key the key
 * @param msg the message
 * @param msglen its length
 * @param ctx the context string
 * @param ctxlen its length; 0 for none
 * @param[out] siglen the signature's length (in sig)
 * @return 1 on success, 0 otherwise.
 */
static int sign(EVP_PKEY *key, const unsigned char *msg, size_t msglen, const unsigned char *ctx,
                size_t ctxlen, size_t *siglen) {
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL;
    OSSL_PARAM p[2] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctxlen),
        OSSL_PARAM_END};
    int ok;

    *siglen = BUF_LEN;
    ok = m != NULL &&
         EVP_DigestSignInit_ex(m, &pc, NULL, NULL, "provider=oqsprovider", key, NULL) > 0 &&
         (ctxlen == 0 || EVP_PKEY_CTX_set_params(pc, p) > 0) &&
         EVP_DigestSign(m, sig, siglen, msg, msglen) > 0;
    EVP_MD_CTX_free(m);
    return ok;
}

/**
 * Writes the vector file of a hybrid signature.
 *
 * @param name the algorithm
 * @param with_ctx whether its PQ scheme takes a context string
 * @return 1 on success, 0 otherwise (reported).
 */
static int sig_file(const char *name, int with_ctx) {
    static const unsigned char ctx[16] = "oqs-provider ctx";
    FILE *f = open_file("sig", name,
                        "two key pairs, each signing a message with an empty context and, where "
                        "the PQ scheme takes one, a 16-byte context; keys");
    int ok = f != NULL, n = 0;

    for (int i = 0; ok && i < 2; i++) {
        EVP_PKEY *key = NULL;
        size_t publen = 0, privlen = 0;
        char msg[64];
        size_t msglen = (size_t)snprintf(msg, sizeof(msg), "oqs-provider vector message %d", i);

        ok = keypair(name, &key, &publen, &privlen);
        for (int c = 0; ok && c < (with_ctx ? 2 : 1); c++) {
            size_t siglen = 0, ctxlen = c == 1 ? sizeof(ctx) : 0;

            ok = sign(key, (const unsigned char *)msg, msglen, ctx, ctxlen, &siglen);
            if (!ok) {
                fprintf(stderr, "%s: signing failed\n", name);
                break;
            }
            fprintf(f, "\ntcId = %d\n", n++);
            hex_line(f, "pk", pub, publen);
            hex_line(f, "sk", priv, privlen);
            hex_line(f, "msg", (const unsigned char *)msg, msglen);
            hex_line(f, "ctx", ctx, ctxlen);
            hex_line(f, "sig", sig, siglen);
        }
        EVP_PKEY_free(key);
    }
    if (f != NULL) {
        fclose(f);
    }
    return ok;
}

int main(int argc, char **argv) {
    int ok = 1;

    if (argc != 5) {
        fprintf(stderr,
                "usage: %s <oqs-provider lib dir> <oqs-provider version> <liboqs version> "
                "<tests/vectors>\n",
                argv[0]);
        return 2;
    }
    provider_version = argv[2];
    liboqs_version = argv[3];
    out_dir = argv[4];
    if (!OSSL_PROVIDER_set_default_search_path(NULL, argv[1]) ||
        OSSL_PROVIDER_load(NULL, "oqsprovider") == NULL ||
        OSSL_PROVIDER_load(NULL, "default") == NULL) {
        fprintf(stderr, "cannot load oqs-provider from %s\n", argv[1]);
        return 1;
    }
    for (size_t i = 0; i < sizeof(kems) / sizeof(kems[0]); i++) {
        ok &= kem_file(kems[i]);
    }
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        ok &= sig_file(sigs[i].name, sigs[i].ctx);
    }
    return ok ? 0 : 1;
}
