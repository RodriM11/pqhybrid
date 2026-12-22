/* SPDX-License-Identifier: Apache-2.0 */

/* HQC-KEM groups for TLS 1.3, draft-preussmattsson-tls-hqckem-03
 * (docs/constructions/kem/tls_hqckem_03.md). Internal; names follow docs/DESIGN.md, section 6.1.
 *
 * Wire order: HQC, then ML-KEM, then X25519/X448, as in the group names, in the public key
 * (client key share), the ciphertext (server key share) and the shared secret; the secret key
 * (pqhybrid-defined) is the component secret keys in that order, ML-KEM in expanded form. */

#ifndef PQH_TLS_HQCKEM_03_H
#define PQH_TLS_HQCKEM_03_H

#include "../common/kem_concat.h"
#include "../kem_internal.h"

typedef struct {
    PQH_KEM_COMP_ID hqc; /* HQC */
    int has_mlkem;
    PQH_KEM_COMP_ID mlkem; /* ML-KEM, if has_mlkem */
    int has_classical;
    PQH_KEM_COMP_ID classical; /* X25519 or X448, if has_classical */
} PQH_TLS_HQCKEM_03_PARAMS;

#define PQH_TLS_HQCKEM_03_PK_LEN(hqc, mlkem, classical)                                            \
    (PQH_COMP_PK_LEN_##hqc + PQH_COMP_PK_LEN_##mlkem + PQH_COMP_PK_LEN_##classical)
#define PQH_TLS_HQCKEM_03_SK_LEN(hqc, mlkem, classical)                                            \
    (PQH_COMP_SK_LEN_##hqc + PQH_COMP_SK_LEN_##mlkem + PQH_COMP_SK_LEN_##classical)
#define PQH_TLS_HQCKEM_03_CT_LEN(hqc, mlkem, classical)                                            \
    (PQH_COMP_CT_LEN_##hqc + PQH_COMP_CT_LEN_##mlkem + PQH_COMP_CT_LEN_##classical)
#define PQH_TLS_HQCKEM_03_SS_LEN(hqc, mlkem, classical)                                            \
    (PQH_COMP_SS_LEN_##hqc + PQH_COMP_SS_LEN_##mlkem + PQH_COMP_SS_LEN_##classical)

/* Slot constraints of construction.def; NONE stands for an empty optional slot. */
#define PQH_TLS_HQCKEM_03_CHECK(hqc, mlkem, classical)                                             \
    _Static_assert(PQH_COMP_FAMILY_##hqc == PQH_FAMILY_HQC, "tls_hqckem_03: hqc must be HQC");     \
    _Static_assert(PQH_COMP_FAMILY_##mlkem == PQH_FAMILY_MLKEM ||                                  \
                       PQH_COMP_FAMILY_##mlkem == PQH_COMP_FAMILY_NONE,                            \
                   "tls_hqckem_03: mlkem must be ML-KEM or NONE");                                 \
    _Static_assert(PQH_COMP_FAMILY_##classical == PQH_FAMILY_XDH ||                                \
                       PQH_COMP_FAMILY_##classical == PQH_COMP_FAMILY_NONE,                        \
                   "tls_hqckem_03: classical must be X25519, X448 or NONE")

/**
 * Generates a key pair.
 *
 * @param p the algorithm's components
 * @param[out] pk client key share: the components' public keys in wire order
 * @param[out] sk secret key: the components' secret keys in wire order; cleansed on failure
 * @return PQH_SUCCESS, or a component's failure status.
 */
PQH_INTERNAL PQH_STATUS pqh_tls_hqckem_03_keypair(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *pk,
                                                  uint8_t *sk);

/**
 * Encapsulates to a client key share.
 *
 * @param p the algorithm's components
 * @param[out] ct server key share: the components' ciphertexts in wire order
 * @param[out] ss shared secret: the components' shared secrets in wire order; cleansed on failure
 * @param pk client key share
 * @return PQH_SUCCESS, or PQH_ERROR for a key share a component rejects (ML-KEM encapsulation key
 *         check, all-zero X25519/X448 secret).
 */
PQH_INTERNAL PQH_STATUS pqh_tls_hqckem_03_encaps(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *ct,
                                                 uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates a server key share.
 *
 * @param p the algorithm's components
 * @param[out] ss shared secret; cleansed on failure
 * @param ct server key share
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR for an all-zero X25519/X448 secret; HQC and ML-KEM reject
 *         implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_tls_hqckem_03_decaps(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *ss,
                                                 const uint8_t *ct, const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the concatenation, in the wire order.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_tls_hqckem_03_layout(const PQH_TLS_HQCKEM_03_PARAMS *p, PQH_KEM_VALUE value,
                                           PQH_KEM_LAYOUT *out);

#endif /* PQH_TLS_HQCKEM_03_H */
