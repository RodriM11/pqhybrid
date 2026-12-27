/* SPDX-License-Identifier: Apache-2.0 */

/* The hybrid KEMs of oqs-provider (docs/constructions/kem/oqsprovider.md). Internal; names follow
 * docs/DESIGN.md, section 6.1. A signature construction has the same name, so the functions take
 * the prefix pqh_oqsprovider_kem and the types and macros PQH_OQSPROVIDER_KEM
 * (scripts/generate.py).
 *
 * With first and second the two components in the algorithm's order (classical first, or PQ
 * first for PQ_FIRST), and L(x) the length of x as 4 bytes big-endian:
 *
 *   pk = L(classical pk) || first pk || second pk
 *   sk = L(classical sk) || first sk || second sk
 *   ct = first ct || second ct
 *   ss = first ss || second ss   (raw)
 *
 * The classical secret key is the raw key for X25519/X448, and for ECDH an ECPrivateKey (RFC 5915,
 * DER) with the curve's OID and the public key, as OpenSSL's i2d_PrivateKey() writes it. The
 * length fields are fixed for each algorithm; input with another value is rejected. */

#ifndef PQH_OQSPROVIDER_KEM_H
#define PQH_OQSPROVIDER_KEM_H

#include "../kem_internal.h"
#include "../kem_layout.h"
#include "common/component_kem/component_kem.h"
#include "common/components/ec_scalar.h"

typedef enum {
    PQH_OQSPROVIDER_KEM_ORDER_CLASSICAL_FIRST,
    PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST
} PQH_OQSPROVIDER_KEM_ORDER;

typedef struct {
    PQH_KEM_COMP_ID classical; /* X25519, X448 or ECDH */
    PQH_KEM_COMP_ID pq;
    PQH_OQSPROVIDER_KEM_ORDER order; /* which component comes first */
} PQH_OQSPROVIDER_KEM_PARAMS;

/* Length of each length field. */
#define PQH_OQSPROVIDER_KEM_LEN_FIELD 4

/* Length of the classical secret key: the ECPrivateKey with the public key for ECDH, raw for
 * XDH. */
#define PQH_OQSPROVIDER_KEM_TRAD_SK_LEN(classical)                                                 \
    (PQH_COMP_FAMILY_##classical == PQH_FAMILY_ECDH                                                \
         ? PQH_EC_PRIVATE_KEY_WITH_PK_LEN(PQH_COMP_SK_LEN_##classical)                             \
         : PQH_COMP_SK_LEN_##classical)

#define PQH_OQSPROVIDER_KEM_PK_LEN(classical, pq, order)                                           \
    (PQH_OQSPROVIDER_KEM_LEN_FIELD + PQH_COMP_PK_LEN_##classical + PQH_COMP_PK_LEN_##pq)
#define PQH_OQSPROVIDER_KEM_SK_LEN(classical, pq, order)                                           \
    (PQH_OQSPROVIDER_KEM_LEN_FIELD + PQH_OQSPROVIDER_KEM_TRAD_SK_LEN(classical) +                  \
     PQH_COMP_SK_LEN_##pq)
#define PQH_OQSPROVIDER_KEM_CT_LEN(classical, pq, order)                                           \
    (PQH_COMP_CT_LEN_##classical + PQH_COMP_CT_LEN_##pq)
#define PQH_OQSPROVIDER_KEM_SS_LEN(classical, pq, order)                                           \
    (PQH_COMP_SS_LEN_##classical + PQH_COMP_SS_LEN_##pq)

/* Slot constraints of construction.def, and the classical components this construction encodes. */
#define PQH_OQSPROVIDER_KEM_CHECK(classical, pq, order)                                            \
    _Static_assert(PQH_COMP_##classical == PQH_COMP_X25519 ||                                      \
                       PQH_COMP_##classical == PQH_COMP_X448 ||                                    \
                       PQH_COMP_##classical == PQH_COMP_ECDH_P256 ||                               \
                       PQH_COMP_##classical == PQH_COMP_ECDH_P384,                                 \
                   "oqsprovider: classical must be X25519, X448 or ECDH P-256/P-384");             \
    _Static_assert(PQH_COMP_ROLE_##pq == PQH_ROLE_PQ, "oqsprovider: pq must be a PQ KEM")

/**
 * Generates a key pair: one per component.
 *
 * @param p the algorithm's components and order
 * @param[out] pk public key, PQH_OQSPROVIDER_KEM_PK_LEN bytes
 * @param[out] sk secret key, PQH_OQSPROVIDER_KEM_SK_LEN bytes; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_kem_keypair(const PQH_OQSPROVIDER_KEM_PARAMS *p,
                                                    uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates to each component's public key.
 *
 * @param p the algorithm's components and order
 * @param[out] ct ciphertext, PQH_OQSPROVIDER_KEM_CT_LEN bytes
 * @param[out] ss shared secret, PQH_OQSPROVIDER_KEM_SS_LEN bytes; cleansed on failure
 * @param pk public key
 * @return PQH_SUCCESS, or PQH_ERROR for a public key whose length field is not the classical
 *         public key's length, a public key a component rejects (ML-KEM encapsulation key check,
 *         an invalid EC point, an X25519/X448 key giving an all-zero secret) or a component
 *         failure.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_kem_encaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ct,
                                                   uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates each component's ciphertext.
 *
 * @param p the algorithm's components and order
 * @param[out] ss shared secret, PQH_OQSPROVIDER_KEM_SS_LEN bytes; cleansed on failure
 * @param ct ciphertext
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR for a secret key whose length field is not the classical
 *         secret key's length, an ECPrivateKey not in the exact encoding above or whose public
 *         key is not the scalar's, a ciphertext the classical component rejects, or a component
 *         failure; the PQ KEMs reject implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_kem_decaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ss,
                                                   const uint8_t *ct, const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the length field, then the components in
 * the algorithm's order.
 *
 * @param p the algorithm's components and order
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_oqsprovider_kem_layout(const PQH_OQSPROVIDER_KEM_PARAMS *p,
                                             PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);

#endif /* PQH_OQSPROVIDER_KEM_H */
