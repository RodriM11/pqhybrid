/* SPDX-License-Identifier: Apache-2.0 */

/* Uniform API of signature components (docs/DESIGN.md, sections 7.3-7.4). Internal; not
 * installed. Same structure as component_kem.h. */

#ifndef PQH_COMPONENT_SIG_H
#define PQH_COMPONENT_SIG_H

#include "../components/components.h"

/* A backend's implementation of one signature component. Functions may assume valid,
 * non-NULL arguments: the dispatch checks them, rejects a non-empty context for components
 * without CTX_STR and signature lengths outside [sig_min_len, sig_max_len], and cleanses
 * secret outputs on failure. sign sets *sig_len, at most sig_max_len. verify returns
 * PQH_SUCCESS or PQH_ERR_VERIFY, and PQH_ERROR only for an internal failure. */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    PQH_STATUS (*pk_from_sk)(const void *h, uint8_t *pk, const uint8_t *sk);
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    PQH_STATUS (*sign)(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                       size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    PQH_STATUS (*verify)(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                         size_t sig_len, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    /* clang-format on */
    const void *h;
} PQH_COMP_SIG_IMPL;

PQH_INTERNAL extern const PQH_COMP_SIG_IMPL *const pqh_comp_sig_table[PQH_SIG_COMP__COUNT + 1];

/**
 * Whether a signature component is in this build.
 *
 * @param id component identifier; out-of-range values give 0
 * @return 1 if its table entry exists, 0 otherwise.
 */
PQH_INTERNAL int pqh_comp_sig_available(PQH_SIG_COMP_ID id);

/**
 * Generates a key pair of a component.
 *
 * @param id component identifier
 * @param[out] pk public key, pk_len bytes of the component's metadata
 * @param[out] sk secret key, sk_len bytes; cleansed on failure
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build; PQH_ERR_INVALID_ARG
 * for a NULL buffer; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_keypair(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk);

/**
 * Derives a key pair of a component deterministically from a seed (SEED_KEYGEN).
 *
 * @param id component identifier
 * @param[out] pk public key, pk_len bytes
 * @param[out] sk secret key, sk_len bytes; cleansed on failure
 * @param seed seed, seed_len bytes of the component's metadata
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build or whose backend
 * does not implement seed key generation; PQH_ERR_INVALID_ARG for a NULL buffer;
 * PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_keypair_from_seed(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                                       const uint8_t *seed);

/**
 * Computes the public key of a component's private key (PK_FROM_SK), e.g. Q = d * G for ECDH.
 * This is not key generation: the private key is given, and only the public key is derived.
 *
 * @param id component identifier
 * @param[out] pk public key, pk_len bytes of the component's metadata
 * @param sk private key, sk_len bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build or whose backend
 * does not implement it; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 * PQH_init(); PQH_ERROR for an invalid private key (e.g. an ECDH scalar outside [1, n-1]) or if
 * the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_pk_from_sk(PQH_SIG_COMP_ID id, uint8_t *pk, const uint8_t *sk);

/**
 * Signs a message with a component. On failure, sig is cleansed (sig_max_len bytes) and *sig_len
 * is 0.
 *
 * @param id component identifier
 * @param[out] sig signature, at most sig_max_len bytes
 * @param[out] sig_len signature length, in [sig_min_len, sig_max_len]
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length; non-zero only for components with CTX_STR
 * @param sk secret key, sk_len bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build or a non-empty
 * context without CTX_STR; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 * PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_sign(PQH_SIG_COMP_ID id, uint8_t *sig, size_t *sig_len,
                                          const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                          size_t ctxlen, const uint8_t *sk);

/**
 * Verifies a component signature.
 *
 * @param id component identifier
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len signature length; outside [sig_min_len, sig_max_len] it does not verify
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length; non-zero only for components with CTX_STR
 * @param pk public key, pk_len bytes
 * @return PQH_SUCCESS for a valid signature; PQH_ERR_VERIFY for an invalid signature or public
 *         key; PQH_ERR_UNSUPPORTED for a component not in this build; PQH_ERR_INVALID_ARG for a
 * NULL buffer; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR for an internal failure.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_verify(PQH_SIG_COMP_ID id, const uint8_t *m, size_t mlen,
                                            const uint8_t *sig, size_t sig_len, const uint8_t *ctx,
                                            size_t ctxlen, const uint8_t *pk);

#endif /* PQH_COMPONENT_SIG_H */
