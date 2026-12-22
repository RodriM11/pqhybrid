/* SPDX-License-Identifier: Apache-2.0 */

/* ML-KEM/X448 hybrid groups for TLS 1.3, draft-preussmattsson-tls-mlkem1024-x448-04
 * (docs/constructions/kem/tls_mlkem_x448_04.md). Internal; names follow docs/DESIGN.md,
 * section 6.1.
 *
 * Wire order: ML-KEM first, then X448, in the public key (client key share), the ciphertext
 * (server key share) and the shared secret; the secret key (pqhybrid-defined) is the component
 * secret keys in that order, ML-KEM in expanded form. */

#ifndef PQH_TLS_MLKEM_X448_04_H
#define PQH_TLS_MLKEM_X448_04_H

#include "../common/kem_concat.h"
#include "../kem_internal.h"

typedef struct {
    PQH_KEM_COMP_ID pq;        /* ML-KEM */
    PQH_KEM_COMP_ID classical; /* X448 */
} PQH_TLS_MLKEM_X448_04_PARAMS;

#define PQH_TLS_MLKEM_X448_04_PK_LEN(pq, classical)                                                \
    (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_TLS_MLKEM_X448_04_SK_LEN(pq, classical)                                                \
    (PQH_COMP_SK_LEN_##pq + PQH_COMP_SK_LEN_##classical)
#define PQH_TLS_MLKEM_X448_04_CT_LEN(pq, classical)                                                \
    (PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_TLS_MLKEM_X448_04_SS_LEN(pq, classical)                                                \
    (PQH_COMP_SS_LEN_##pq + PQH_COMP_SS_LEN_##classical)

/* Slot constraints of construction.def. */
#define PQH_TLS_MLKEM_X448_04_CHECK(pq, classical)                                                 \
    _Static_assert(PQH_COMP_FAMILY_##pq == PQH_FAMILY_MLKEM,                                       \
                   "tls_mlkem_x448_04: pq must be ML-KEM");                                        \
    _Static_assert(PQH_COMP_ROLE_##classical == PQH_ROLE_CLASSICAL &&                              \
                       PQH_COMP_FAMILY_##classical == PQH_FAMILY_XDH,                              \
                   "tls_mlkem_x448_04: classical must be X448")

/**
 * Generates a key pair.
 *
 * @param p the algorithm's components
 * @param[out] pk client key share: ML-KEM encapsulation key || X448 public key
 * @param[out] sk secret key: ML-KEM decapsulation key || X448 private key; cleansed on failure
 * @return PQH_SUCCESS, or a component's failure status.
 */
PQH_INTERNAL PQH_STATUS pqh_tls_mlkem_x448_04_keypair(const PQH_TLS_MLKEM_X448_04_PARAMS *p,
                                                      uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates to a client key share.
 *
 * @param p the algorithm's components
 * @param[out] ct server key share: ML-KEM ciphertext || X448 ephemeral public key
 * @param[out] ss shared secret: ML-KEM shared key || X448 shared secret; cleansed on failure
 * @param pk client key share
 * @return PQH_SUCCESS, or PQH_ERROR for a key share a component rejects (ML-KEM encapsulation key
 *         check, all-zero X448 secret).
 */
PQH_INTERNAL PQH_STATUS pqh_tls_mlkem_x448_04_encaps(const PQH_TLS_MLKEM_X448_04_PARAMS *p,
                                                     uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates a server key share.
 *
 * @param p the algorithm's components
 * @param[out] ss shared secret; cleansed on failure
 * @param ct server key share
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR for an all-zero X448 secret; ML-KEM rejects implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_tls_mlkem_x448_04_decaps(const PQH_TLS_MLKEM_X448_04_PARAMS *p,
                                                     uint8_t *ss, const uint8_t *ct,
                                                     const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): ML-KEM, then X448.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_tls_mlkem_x448_04_layout(const PQH_TLS_MLKEM_X448_04_PARAMS *p,
                                               PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);

#endif /* PQH_TLS_MLKEM_X448_04_H */
