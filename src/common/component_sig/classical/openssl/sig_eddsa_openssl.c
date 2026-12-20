/* SPDX-License-Identifier: Apache-2.0 */

/* Ed25519 (RFC 8032, pure Ed25519, no context) through OpenSSL (docs/DESIGN.md, sections 7.2
 * and 7.4). Keys and signatures are raw byte strings; the seed of keypair_from_seed is the
 * 32-byte private key. */

#include "../../../backend/openssl_helpers.h"
#include "../../component_sig.h"

/* Compiled only when one of its components is in the build. */
#if defined(PQH_COMP_ENABLED_ED25519)

typedef struct {
    const char *type; /* OpenSSL key type */
    size_t key_len;
    size_t sig_len;
} EDDSA;

/**
 * Generates a key pair with OpenSSL's key generation.
 *
 * @param h the EdDSA parameters (key type, key and signature lengths)
 * @param[out] pk public key, h->key_len bytes
 * @param[out] sk private key, h->key_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS eddsa_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const EDDSA *e = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_raw_keygen(e->type, e->key_len, pk, sk, NULL) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Derives a key pair from a seed: the seed is the private key and OpenSSL derives the public key.
 *
 * @param h the EdDSA parameters
 * @param[out] pk public key, h->key_len bytes
 * @param[out] sk private key (a copy of the seed), h->key_len bytes
 * @param seed seed, h->key_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS eddsa_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed) {
    const EDDSA *e = h;
    EVP_PKEY *key;

    pqh_openssl_err_mark();
    key = pqh_openssl_raw_private(e->type, e->key_len, seed, pk);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    EVP_PKEY_free(key);
    for (size_t i = 0; i < e->key_len; i++) {
        sk[i] = seed[i];
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Signs a message with pure EdDSA (no context string; deterministic).
 *
 * @param h the EdDSA parameters
 * @param[out] sig signature, h->sig_len bytes
 * @param[out] sig_len set to h->sig_len
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx unused (no context support)
 * @param ctxlen must be 0
 * @param sk private key, h->key_len bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a non-empty context; PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS eddsa_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const EDDSA *e = h;
    EVP_PKEY *key;
    EVP_MD_CTX *md_ctx = NULL;
    size_t len = e->sig_len;
    PQH_STATUS ret = PQH_ERROR;

    (void)ctx;
    if (ctxlen != 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    pqh_openssl_err_mark();
    key = pqh_openssl_raw_private(e->type, e->key_len, sk, NULL);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx != NULL &&
        EVP_DigestSignInit_ex(md_ctx, NULL, NULL, pqh_openssl_libctx(), NULL, key, NULL) > 0 &&
        EVP_DigestSign(md_ctx, sig, &len, m, mlen) > 0 && len == e->sig_len) {
        ret = PQH_SUCCESS;
    }
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    if (ret != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("signing");
    }
    *sig_len = len;
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Verifies a pure EdDSA signature.
 *
 * @param h the EdDSA parameters
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len signature length
 * @param ctx unused (no context support)
 * @param ctxlen must be 0
 * @param pk public key, h->key_len bytes
 * @return PQH_SUCCESS for a valid signature; PQH_ERR_VERIFY for an invalid signature or public
 *         key; PQH_ERR_UNSUPPORTED for a non-empty context; PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS eddsa_verify(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                               size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *pk) {
    const EDDSA *e = h;
    EVP_PKEY *key;
    EVP_MD_CTX *md_ctx;
    int ok = 0;

    (void)ctx;
    if (ctxlen != 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    pqh_openssl_err_mark();
    key = pqh_openssl_raw_public(e->type, e->key_len, pk);
    if (key == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERR_VERIFY;
    }
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL ||
        EVP_DigestVerifyInit_ex(md_ctx, NULL, NULL, pqh_openssl_libctx(), NULL, key, NULL) <= 0) {
        EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(key);
        return PQH_OPENSSL_FAIL("verification set-up");
    }
    ok = EVP_DigestVerify(md_ctx, sig, sig_len, m, mlen) == 1;
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    if (!ok) {
        PQH_OPENSSL_REJECT("verification");
        return PQH_ERR_VERIFY;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_COMP_ENABLED_ED25519)
static const EDDSA ed25519 = {"ED25519", 32, 64};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_classical_openssl_ed25519;
const PQH_COMP_SIG_IMPL pqh_classical_openssl_ed25519 = {
    eddsa_keypair, eddsa_keypair_from_seed, eddsa_sign, eddsa_verify, &ed25519,
};
#endif

#else
typedef int pqh_sig_eddsa_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
