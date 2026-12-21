/* SPDX-License-Identifier: Apache-2.0 */

/* PQ signature components through OpenSSL >= 3.5 (docs/DESIGN.md, sections 7.2 and 7.4): the
 * operations shared by ML-DSA (sig_mldsa_openssl.c) and SLH-DSA (sig_slhdsa_openssl.c), which
 * OpenSSL implements through the same interfaces. Key generation uses EVP_PKEY with an optional
 * "seed" parameter; signing and verification use EVP_PKEY_{sign,verify}_message_init() with the
 * prefetched EVP_SIGNATURE and a "context-string" parameter; signing is hedged (OpenSSL's
 * default). Keys are imported for each operation with EVP_PKEY_fromdata(). Internal; compiled
 * when OpenSSL is the PQ backend or for the interop tests (PQH_BUILD_PQ_OPENSSL). */

#ifndef PQH_SIG_PQ_OPENSSL_H
#define PQH_SIG_PQ_OPENSSL_H

#include "../../../backend/openssl_helpers.h"
#include "../../component_sig.h"

/* One parameter set: the h of its PQH_COMP_SIG_IMPL entry. */
typedef struct {
    const char *type; /* OpenSSL key type and signature name, e.g. "ML-DSA-65" */
    PQH_OSSL_SIG sig; /* prefetched signature algorithm */
    size_t pk_len, sk_len, sig_len, seed_len;
} PQH_OSSL_PQ_SIG;

/* The h of a component's entry, with its sizes from components.def. */
#define PQH_OSSL_PQ_SIG_PARAMS(id, text)                                                           \
    {                                                                                              \
        text, PQH_OSSL_SIG_##id, PQH_COMP_PK_LEN_##id, PQH_COMP_SK_LEN_##id,                       \
            PQH_COMP_SIG_MAX_LEN_##id, PQH_COMP_SEED_LEN_##id                                      \
    }

/* Defines the entry pqh_pq_openssl_<lower id> of a component; seed key generation is always
 * provided. */
#define PQH_OSSL_PQ_SIG_ENTRY(id, lower, text)                                                     \
    static const PQH_OSSL_PQ_SIG params_##lower = PQH_OSSL_PQ_SIG_PARAMS(id, text);                \
    PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_openssl_##lower;                            \
    const PQH_COMP_SIG_IMPL pqh_pq_openssl_##lower = {                                             \
        pqh_openssl_pq_sig_keypair,                                                                \
        pqh_openssl_pq_sig_keypair_from_seed,                                                      \
        NULL,                                                                                      \
        pqh_openssl_pq_sig_sign,                                                                   \
        pqh_openssl_pq_sig_verify,                                                                 \
        &params_##lower,                                                                           \
    };

/**
 * Generates a key pair with OpenSSL's key generation.
 *
 * @param h the parameter set (PQH_OSSL_PQ_SIG)
 * @param[out] pk public key, pk_len bytes
 * @param[out] sk private key, sk_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_pq_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk);

/**
 * Derives a key pair from a seed (ML-DSA: xi; SLH-DSA: SK.seed || SK.prf || PK.seed).
 *
 * @param h the parameter set (PQH_OSSL_PQ_SIG)
 * @param[out] pk public key, pk_len bytes
 * @param[out] sk private key, sk_len bytes
 * @param seed seed, seed_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_pq_sig_keypair_from_seed(const void *h, uint8_t *pk,
                                                             uint8_t *sk, const uint8_t *seed);

/**
 * Signs a message (pure, hedged) under a context string.
 *
 * @param h the parameter set (PQH_OSSL_PQ_SIG)
 * @param[out] sig signature, sig_len bytes
 * @param[out] sig_len set to the signature length
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most 255 (the dispatch has checked CTX_STR)
 * @param sk private key, sk_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid sk, a too long context or an OpenSSL
 *         failure.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_pq_sig_sign(const void *h, uint8_t *sig, size_t *sig_len,
                                                const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                                size_t ctxlen, const uint8_t *sk);

/**
 * Verifies a signature (pure) under a context string.
 *
 * @param h the parameter set (PQH_OSSL_PQ_SIG)
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len signature length (checked by the dispatch)
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @param pk public key, pk_len bytes
 * @return PQH_SUCCESS for a valid signature; PQH_ERR_VERIFY for an invalid signature, public key
 *         or context length.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_pq_sig_verify(const void *h, const uint8_t *m, size_t mlen,
                                                  const uint8_t *sig, size_t sig_len,
                                                  const uint8_t *ctx, size_t ctxlen,
                                                  const uint8_t *pk);

#endif /* PQH_SIG_PQ_OPENSSL_H */
