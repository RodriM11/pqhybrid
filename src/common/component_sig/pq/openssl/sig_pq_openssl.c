/* SPDX-License-Identifier: Apache-2.0 */

/* PQ signature operations shared by ML-DSA and SLH-DSA through OpenSSL >= 3.5; see
 * sig_pq_openssl.h. */

#include <openssl/core_names.h>

#include "sig_pq_openssl.h"

#if defined(PQH_BUILD_PQ_OPENSSL)

PQH_STATUS pqh_openssl_pq_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const PQH_OSSL_PQ_SIG *d = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(d->type, NULL, 0, pk, d->pk_len, sk, d->sk_len) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

PQH_STATUS pqh_openssl_pq_sig_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                                const uint8_t *seed) {
    const PQH_OSSL_PQ_SIG *d = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(d->type, seed, d->seed_len, pk, d->pk_len, sk, d->sk_len) !=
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
static EVP_PKEY_CTX *message_ctx(const PQH_OSSL_PQ_SIG *d, EVP_PKEY *key, const uint8_t *ctx,
                                 size_t ctxlen, int verify) {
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

PQH_STATUS pqh_openssl_pq_sig_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                                   size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t *sk) {
    static const uint8_t empty = 0;
    const PQH_OSSL_PQ_SIG *d = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *pctx;
    size_t len = d->sig_len;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(d->type, sk, d->sk_len, 1);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    pctx = message_ctx(d, key, ctx, ctxlen, 0);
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

PQH_STATUS pqh_openssl_pq_sig_verify(const void *h, const uint8_t *m, size_t mlen,
                                     const uint8_t *sig, size_t sig_len, const uint8_t *ctx,
                                     size_t ctxlen, const uint8_t *pk) {
    static const uint8_t empty = 0;
    const PQH_OSSL_PQ_SIG *d = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *pctx;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(d->type, pk, d->pk_len, 0);
    if (key == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERR_VERIFY;
    }
    pctx = message_ctx(d, key, ctx, ctxlen, 1);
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

#else
typedef int pqh_sig_pq_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
