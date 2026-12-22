/* SPDX-License-Identifier: Apache-2.0 */

/* Composite ML-KEM, draft-ietf-lamps-pq-composite-kem-24
 * (docs/constructions/kem/lamps_composite_kem.md). Internal; names follow docs/DESIGN.md,
 * section 6.1.
 *
 *   pk = mlkemPK || tradPK,  ct = mlkemCT || tradCT
 *   sk = mlkemSeed (d || z, 64 bytes) || tradSK, where tradSK is the raw X25519/X448 private key,
 *        or for ECDH an ECPrivateKey (RFC 5915, DER) with the curve's OID as parameters and no
 *        public key
 *   ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
 *
 * Decapsulation needs tradPK, which sk does not carry: the classical component computes it from
 * tradSK (pk_from_sk). */

#ifndef PQH_LAMPS_COMPOSITE_KEM_H
#define PQH_LAMPS_COMPOSITE_KEM_H

#include "../kem_internal.h"
#include "common/component_kem/component_kem.h"

typedef struct {
    PQH_KEM_COMP_ID pq;        /* ML-KEM */
    PQH_KEM_COMP_ID classical; /* X25519, X448 or ECDH */
    const uint8_t *label;
    size_t label_len;
} PQH_LAMPS_COMPOSITE_KEM_PARAMS;

/* Length of the ML-KEM seed d || z at the start of the secret key. */
#define PQH_LAMPS_COMPOSITE_KEM_SEED_LEN 64

/* Length of tradSK per traditional component: raw for XDH; ECPrivateKey DER for ECDH
 * (SEQUENCE { INTEGER 1, OCTET STRING d, [0] OID }), fixed for a given curve. A component without
 * an entry here cannot be used in this construction (the size macros do not expand). */
#define PQH_LAMPS_COMPOSITE_KEM_TRAD_SK_LEN_X25519    32
#define PQH_LAMPS_COMPOSITE_KEM_TRAD_SK_LEN_X448      56
#define PQH_LAMPS_COMPOSITE_KEM_TRAD_SK_LEN_ECDH_P256 51
#define PQH_LAMPS_COMPOSITE_KEM_TRAD_SK_LEN_ECDH_P384 64

#define PQH_LAMPS_COMPOSITE_KEM_PK_LEN(pq, classical)                                              \
    (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_LAMPS_COMPOSITE_KEM_SK_LEN(pq, classical)                                              \
    (PQH_LAMPS_COMPOSITE_KEM_SEED_LEN + PQH_LAMPS_COMPOSITE_KEM_TRAD_SK_LEN_##classical)
#define PQH_LAMPS_COMPOSITE_KEM_CT_LEN(pq, classical)                                              \
    (PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_LAMPS_COMPOSITE_KEM_SS_LEN(pq, classical) 32

/* Slot constraints of construction.def. */
#define PQH_LAMPS_COMPOSITE_KEM_CHECK(pq, classical)                                               \
    _Static_assert(PQH_COMP_FAMILY_##pq == PQH_FAMILY_MLKEM &&                                     \
                       (PQH_COMP_FLAGS_##pq & PQH_COMP_F_SEED_KEYGEN) &&                           \
                       PQH_COMP_SEED_LEN_##pq == PQH_LAMPS_COMPOSITE_KEM_SEED_LEN,                 \
                   "lamps_composite_kem: pq must be ML-KEM with seed key generation");             \
    _Static_assert(PQH_COMP_ROLE_##classical == PQH_ROLE_CLASSICAL &&                              \
                       (PQH_COMP_FLAGS_##classical & PQH_COMP_F_PK_FROM_SK),                       \
                   "lamps_composite_kem: classical must compute its public key from its private "  \
                   "key")

/**
 * Generates a key pair (section 3.1): a random ML-KEM seed, and a fresh traditional key pair.
 *
 * @param p the algorithm's parameters
 * @param[out] pk public key, PQH_LAMPS_COMPOSITE_KEM_PK_LEN bytes
 * @param[out] sk private key, PQH_LAMPS_COMPOSITE_KEM_SK_LEN bytes; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_lamps_composite_kem_keypair(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p,
                                                        uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates (section 3.2).
 *
 * @param p the algorithm's parameters
 * @param[out] ct ciphertext, PQH_LAMPS_COMPOSITE_KEM_CT_LEN bytes
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param pk public key
 * @return PQH_SUCCESS, or PQH_ERROR for a public key a component rejects (ML-KEM encapsulation
 *         key check, EC point validation, X25519/X448 key of small order) or a component failure.
 */
PQH_INTERNAL PQH_STATUS pqh_lamps_composite_kem_encaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p,
                                                       uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates (section 3.3).
 *
 * @param p the algorithm's parameters
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param ct ciphertext
 * @param sk private key
 * @return PQH_SUCCESS, or PQH_ERROR for a malformed private key (an ECPrivateKey not in the exact
 *         encoding above, a scalar out of range), a ciphertext the traditional component rejects,
 *         or a component failure; ML-KEM rejects implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_lamps_composite_kem_decaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p,
                                                       uint8_t *ss, const uint8_t *ct,
                                                       const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): ML-KEM, then the traditional component; the
 * shared secret whole.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_lamps_composite_kem_layout(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p,
                                                 PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);

#endif /* PQH_LAMPS_COMPOSITE_KEM_H */
