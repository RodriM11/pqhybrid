/* SPDX-License-Identifier: Apache-2.0 */

/* Generic concatenation hybrids of RFC 9954 (docs/constructions/kem/rfc9954.md). Internal; names
 * follow docs/DESIGN.md, section 6.1.
 *
 * Wire order: the definition's component order (wire), the same in the public key (client key
 * share), the ciphertext (server key share) and the shared secret; the secret key
 * (pqhybrid-defined) is the component secret keys in that order, ML-KEM in expanded form. At
 * least two components; the pq slot is not ML-KEM (ML-KEM with an EC group alone is RFC
 * 10024's). */

#ifndef PQH_RFC9954_H
#define PQH_RFC9954_H

#include "../common/kem_concat.h"
#include "../kem_internal.h"

typedef struct {
    int has_mlkem;
    PQH_KEM_COMP_ID mlkem; /* ML-KEM, if has_mlkem */
    PQH_KEM_COMP_ID pq;    /* the other PQ KEM */
    int has_classical;
    PQH_KEM_COMP_ID classical; /* X25519, X448, ECDH P-256 or P-384, if has_classical */
    size_t n;                  /* number of components, 2 or 3 */
    PQH_KEM_COMP_ID wire[PQH_KEM_CONCAT_MAX]; /* the components in wire order */
} PQH_RFC9954_PARAMS;

#define PQH_RFC9954_PK_LEN(mlkem, pq, classical)                                                   \
    (PQH_COMP_PK_LEN_##mlkem + PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_RFC9954_SK_LEN(mlkem, pq, classical)                                                   \
    (PQH_COMP_SK_LEN_##mlkem + PQH_COMP_SK_LEN_##pq + PQH_COMP_SK_LEN_##classical)
#define PQH_RFC9954_CT_LEN(mlkem, pq, classical)                                                   \
    (PQH_COMP_CT_LEN_##mlkem + PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_RFC9954_SS_LEN(mlkem, pq, classical)                                                   \
    (PQH_COMP_SS_LEN_##mlkem + PQH_COMP_SS_LEN_##pq + PQH_COMP_SS_LEN_##classical)

/* Slot constraints of construction.def, and the two beyond it: at least two components, and pq
 * not ML-KEM. NONE stands for an empty optional slot. */
#define PQH_RFC9954_CHECK(mlkem, pq, classical)                                                    \
    _Static_assert(PQH_COMP_FAMILY_##mlkem == PQH_FAMILY_MLKEM ||                                  \
                       PQH_COMP_FAMILY_##mlkem == PQH_COMP_FAMILY_NONE,                            \
                   "rfc9954: mlkem must be ML-KEM or NONE");                                       \
    _Static_assert(PQH_COMP_ROLE_##pq == PQH_ROLE_PQ && PQH_COMP_FAMILY_##pq != PQH_FAMILY_MLKEM,  \
                   "rfc9954: pq must be a PQ KEM other than ML-KEM");                              \
    _Static_assert(PQH_COMP_ROLE_##classical == PQH_ROLE_CLASSICAL ||                              \
                       PQH_COMP_FAMILY_##classical == PQH_COMP_FAMILY_NONE,                        \
                   "rfc9954: classical must be a classical KEM or NONE");                          \
    _Static_assert(PQH_COMP_FAMILY_##mlkem != PQH_COMP_FAMILY_NONE ||                              \
                       PQH_COMP_FAMILY_##classical != PQH_COMP_FAMILY_NONE,                        \
                   "rfc9954: a hybrid has at least two components")

/**
 * Generates a key pair.
 *
 * @param p the algorithm's components
 * @param[out] pk client key share: the components' public keys in wire order
 * @param[out] sk secret key: the components' secret keys in wire order; cleansed on failure
 * @return PQH_SUCCESS, or a component's failure status.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc9954_keypair(const PQH_RFC9954_PARAMS *p, uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates to a client key share.
 *
 * @param p the algorithm's components
 * @param[out] ct server key share: the components' ciphertexts in wire order
 * @param[out] ss shared secret: the components' shared secrets in wire order; cleansed on failure
 * @param pk client key share
 * @return PQH_SUCCESS, or PQH_ERROR for a key share a component rejects (ML-KEM encapsulation key
 *         check, an invalid EC point, an all-zero X25519/X448 secret).
 */
PQH_INTERNAL PQH_STATUS pqh_rfc9954_encaps(const PQH_RFC9954_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                           const uint8_t *pk);

/**
 * Decapsulates a server key share.
 *
 * @param p the algorithm's components
 * @param[out] ss shared secret; cleansed on failure
 * @param ct server key share
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid EC point or an all-zero X25519/X448 secret;
 *         the PQ KEMs reject implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc9954_decaps(const PQH_RFC9954_PARAMS *p, uint8_t *ss,
                                           const uint8_t *ct, const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the concatenation, in the wire order.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_rfc9954_layout(const PQH_RFC9954_PARAMS *p, PQH_KEM_VALUE value,
                                     PQH_KEM_LAYOUT *out);

#endif /* PQH_RFC9954_H */
