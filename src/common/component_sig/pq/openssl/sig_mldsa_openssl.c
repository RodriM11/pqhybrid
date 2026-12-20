/* SPDX-License-Identifier: Apache-2.0 */

/* ML-DSA-44/65/87 (FIPS 204, pure ML-DSA) through OpenSSL >= 3.5 (docs/DESIGN.md, sections 7.2
 * and 7.4). Keys are the FIPS 204 public key and expanded private key; the seed of
 * keypair_from_seed is xi. Signing is hedged (OpenSSL's default) and takes a context string of
 * up to 255 bytes. Compiled when OpenSSL is the PQ backend, or for the interop tests
 * (PQH_INTEROP_PQ). */

#include <openssl/core_names.h>

#include "../../../backend/openssl_helpers.h"
#include "../../component_sig.h"

/* Compiled only for the PQ role or the interop tests, and when a component is in the build. */
#if defined(PQH_BUILD_PQ_OPENSSL) &&                                                               \
    (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_44) ||                             \
     defined(PQH_COMP_ENABLED_ML_DSA_65) || defined(PQH_COMP_ENABLED_ML_DSA_87))

/* Parameters of one ML-DSA parameter set. */
typedef struct {
    const char *type; /* OpenSSL key type and signature name, e.g. "ML-DSA-65" */
    PQH_OSSL_SIG sig; /* prefetched signature algorithm */
    size_t pk_len, sk_len, sig_len;
} MLDSA;

#define MLDSA_SEED_LEN 32

/**
 * Generates a key pair with OpenSSL's key generation.
 *
 * @param h the parameter set (MLDSA)
 * @param[out] pk public key, h->pk_len bytes
 * @param[out] sk expanded private key, h->sk_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS mldsa_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const MLDSA *d = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(d->type, NULL, 0, pk, d->pk_len, sk, d->sk_len) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Derives a key pair from a seed (FIPS 204 ML-DSA.KeyGen_internal(xi)).
 *
 * @param h the parameter set (MLDSA)
 * @param[out] pk public key, h->pk_len bytes
 * @param[out] sk expanded private key, h->sk_len bytes
 * @param seed xi, 32 bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS mldsa_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed) {
    const MLDSA *d = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(d->type, seed, MLDSA_SEED_LEN, pk, d->pk_len, sk, d->sk_len) !=
        PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation from a seed");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Sets up a message signing or verification context for a key.
 *
 * @param d the parameter set
 * @param key the key
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most 255
 * @param verify 1 for verification, 0 for signing
 * @return The context (freed by the caller), or NULL if OpenSSL fails.
 */
static EVP_PKEY_CTX *mldsa_ctx(const MLDSA *d, EVP_PKEY *key, const uint8_t *ctx, size_t ctxlen,
                               int verify) {
    static const uint8_t empty = 0;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(pqh_openssl_libctx(), key, NULL);
    OSSL_PARAM params[2];
    int ok;

    params[0] =
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          (void *)(uintptr_t)(ctxlen > 0 ? ctx : &empty), ctxlen);
    params[1] = OSSL_PARAM_construct_end();
    if (pctx == NULL) {
        return NULL;
    }
    ok = verify ? EVP_PKEY_verify_message_init(pctx, pqh_openssl_signature(d->sig), params) > 0
                : EVP_PKEY_sign_message_init(pctx, pqh_openssl_signature(d->sig), params) > 0;
    if (!ok) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    return pctx;
}

/**
 * Signs a message (pure ML-DSA, hedged) under a context string.
 *
 * @param h the parameter set (MLDSA)
 * @param[out] sig signature, h->sig_len bytes
 * @param[out] sig_len set to h->sig_len
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most 255 (the dispatch has checked CTX_STR)
 * @param sk expanded private key, h->sk_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid sk, a too long context or an OpenSSL
 *         failure.
 */
static PQH_STATUS mldsa_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    static const uint8_t empty = 0;
    const MLDSA *d = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *pctx;
    size_t len = d->sig_len;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(d->type, sk, d->sk_len, 1);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    pctx = mldsa_ctx(d, key, ctx, ctxlen, 0);
    ok = pctx != NULL && EVP_PKEY_sign(pctx, sig, &len, mlen > 0 ? m : &empty, mlen) > 0 &&
         len == d->sig_len;
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(key);
    if (!ok) {
        return PQH_OPENSSL_FAIL("signing");
    }
    *sig_len = len;
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Verifies a signature (pure ML-DSA) under a context string.
 *
 * @param h the parameter set (MLDSA)
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len signature length (h->sig_len, checked by the dispatch)
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @param pk public key, h->pk_len bytes
 * @return PQH_SUCCESS for a valid signature; PQH_ERR_VERIFY for an invalid signature, public key
 *         or context length; PQH_ERROR if OpenSSL fails to set up the verification.
 */
static PQH_STATUS mldsa_verify(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                               size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *pk) {
    static const uint8_t empty = 0;
    const MLDSA *d = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *pctx;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(d->type, pk, d->pk_len, 0);
    if (key == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERR_VERIFY;
    }
    pctx = mldsa_ctx(d, key, ctx, ctxlen, 1);
    if (pctx == NULL) {
        EVP_PKEY_free(key);
        PQH_OPENSSL_REJECT("verification set-up");
        return PQH_ERR_VERIFY;
    }
    ok = EVP_PKEY_verify(pctx, sig, sig_len, mlen > 0 ? m : &empty, mlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(key);
    if (!ok) {
        PQH_OPENSSL_REJECT("verification");
        return PQH_ERR_VERIFY;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_44)
static const MLDSA ml_dsa_44 = {"ML-DSA-44", PQH_OSSL_SIG_ML_DSA_44, 1312, 2560, 2420};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_44;
const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_44 = {
    mldsa_keypair, mldsa_keypair_from_seed, mldsa_sign, mldsa_verify, &ml_dsa_44,
};
#endif

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_65)
static const MLDSA ml_dsa_65 = {"ML-DSA-65", PQH_OSSL_SIG_ML_DSA_65, 1952, 4032, 3309};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_65;
const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_65 = {
    mldsa_keypair, mldsa_keypair_from_seed, mldsa_sign, mldsa_verify, &ml_dsa_65,
};
#endif

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_87)
static const MLDSA ml_dsa_87 = {"ML-DSA-87", PQH_OSSL_SIG_ML_DSA_87, 2592, 4896, 4627};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_87;
const PQH_COMP_SIG_IMPL pqh_pq_openssl_ml_dsa_87 = {
    mldsa_keypair, mldsa_keypair_from_seed, mldsa_sign, mldsa_verify, &ml_dsa_87,
};
#endif

#else
typedef int pqh_sig_mldsa_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
