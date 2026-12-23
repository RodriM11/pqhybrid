/* SPDX-License-Identifier: Apache-2.0 */

/* Uniform API of KEM components (docs/DESIGN.md, sections 7.3-7.4). Internal; not installed.
 *
 * Every KEM component, classical or PQ, is reached through pqh_comp_kem_table, generated from
 * components.def and the backend declarations: entry i is the implementation of component i by
 * the backend configured for its role, or NULL if the component is not in this build. */

#ifndef PQH_COMPONENT_KEM_H
#define PQH_COMPONENT_KEM_H

#include "../components/components.h"

/* A backend's implementation of one KEM component. `h` carries the backend's data for the
 * component and is passed to every function. keypair_from_seed is NULL when the backend does
 * not implement it (section 7.3.2). Functions may assume valid, non-NULL arguments of the
 * component's sizes, and output buffers that overlap no input; the dispatch below checks the
 * arguments and cleanses secret outputs on failure. */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    PQH_STATUS (*pk_from_sk)(const void *h, uint8_t *pk, const uint8_t *sk);
    PQH_STATUS (*encaps)(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS(*encaps_derand)
    (const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
    PQH_STATUS (*decaps)(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    const void *h;
} PQH_COMP_KEM_IMPL;

PQH_INTERNAL extern const PQH_COMP_KEM_IMPL *const pqh_comp_kem_table[PQH_KEM_COMP__COUNT + 1];

/**
 * Whether a KEM component is in this build.
 *
 * @param id component identifier; out-of-range values give 0
 * @return 1 if its table entry exists, 0 otherwise.
 */
PQH_INTERNAL int pqh_comp_kem_available(PQH_KEM_COMP_ID id);

/**
 * Generates a key pair of a component.
 *
 * @param id component identifier
 * @param[out] pk public key, pk_len bytes of the component's metadata
 * @param[out] sk secret key, sk_len bytes; cleansed on failure
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build; PQH_ERR_INVALID_ARG
 * for a NULL buffer; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_kem_keypair(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk);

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
PQH_INTERNAL PQH_STATUS pqh_comp_kem_keypair_from_seed(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk,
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
PQH_INTERNAL PQH_STATUS pqh_comp_kem_pk_from_sk(PQH_KEM_COMP_ID id, uint8_t *pk, const uint8_t *sk);

/**
 * Encapsulates to a component public key.
 *
 * @param id component identifier
 * @param[out] ct ciphertext, ct_len bytes
 * @param[out] ss shared secret, ss_len bytes; cleansed on failure
 * @param pk public key, pk_len bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build; PQH_ERR_INVALID_ARG
 * for a NULL buffer; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails or rejects
 * pk.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_kem_encaps(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss,
                                            const uint8_t *pk);

/**
 * Encapsulates to a component public key with the given randomness instead of drawing it
 * (ENCAPS_DERAND): the same coins and pk always give the same ct and ss. For XDH and ECDH the
 * coins are the ephemeral private key, in the component's private-key encoding: ct is its public
 * key and ss the DH output with pk.
 *
 * @param id component identifier
 * @param[out] ct ciphertext, ct_len bytes
 * @param[out] ss shared secret, ss_len bytes; cleansed on failure
 * @param pk public key, pk_len bytes
 * @param coins randomness, coins_len bytes of the component's metadata
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build or whose backend
 * does not implement it; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 * PQH_init(); PQH_ERROR if the backend fails or rejects pk or the coins (e.g. an ECDH scalar
 * outside [1, n-1]).
 */
PQH_INTERNAL PQH_STATUS pqh_comp_kem_encaps_derand(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss,
                                                   const uint8_t *pk, const uint8_t *coins);

/**
 * Decapsulates a component ciphertext.
 *
 * @param id component identifier
 * @param[out] ss shared secret, ss_len bytes; cleansed on failure
 * @param ct ciphertext, ct_len bytes
 * @param sk secret key, sk_len bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a component not in this build; PQH_ERR_INVALID_ARG
 * for a NULL buffer; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails or rejects
 * ct or sk.
 */
PQH_INTERNAL PQH_STATUS pqh_comp_kem_decaps(PQH_KEM_COMP_ID id, uint8_t *ss, const uint8_t *ct,
                                            const uint8_t *sk);

#endif /* PQH_COMPONENT_KEM_H */
