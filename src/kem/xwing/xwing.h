/* SPDX-License-Identifier: Apache-2.0 */

/* X-Wing, draft-connolly-cfrg-xwing-kem-11 (docs/constructions/kem/xwing.md). Internal; names
 * follow docs/DESIGN.md, section 6.1.
 *
 *   sk = 32-byte seed; SHAKE256(sk, 96) = d || z (ML-KEM-768 seed, 64 bytes) || sk_X (32 bytes)
 *   pk = pk_M (1184) || pk_X (32),  ct = ct_M (1088) || ct_X (32)
 *   ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel), XWingLabel = 5c2e2f2f5e5c */

#ifndef PQH_XWING_H
#define PQH_XWING_H

#include "../kem_internal.h"
#include "common/component_kem/component_kem.h"

typedef struct {
    PQH_KEM_COMP_ID pq;        /* ML-KEM-768 */
    PQH_KEM_COMP_ID classical; /* X25519 */
} PQH_XWING_PARAMS;

/* Length of the secret key (seed) and of the shared secret. */
#define PQH_XWING_SEED_LEN 32

#define PQH_XWING_PK_LEN(pq, classical) (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_XWING_SK_LEN(pq, classical) PQH_XWING_SEED_LEN
#define PQH_XWING_CT_LEN(pq, classical) (PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_XWING_SS_LEN(pq, classical) 32

/* Slot constraints of construction.def; X-Wing is defined for ML-KEM-768 and X25519 only. */
#define PQH_XWING_CHECK(pq, classical)                                                             \
    _Static_assert(PQH_COMP_FAMILY_##pq == PQH_FAMILY_MLKEM && PQH_COMP_PK_LEN_##pq == 1184 &&     \
                       (PQH_COMP_FLAGS_##pq & PQH_COMP_F_SEED_KEYGEN) &&                           \
                       PQH_COMP_SEED_LEN_##pq == 64,                                               \
                   "xwing: pq must be ML-KEM-768 with seed key generation");                       \
    _Static_assert(PQH_COMP_FAMILY_##classical == PQH_FAMILY_XDH &&                                \
                       PQH_COMP_PK_LEN_##classical == 32 &&                                        \
                       (PQH_COMP_FLAGS_##classical & PQH_COMP_F_PK_FROM_SK),                       \
                   "xwing: classical must be X25519 with public key computation")

/**
 * Generates a key pair (GenerateKeyPair): a random 32-byte seed and its public key.
 *
 * @param p the algorithm's components
 * @param[out] pk public key, 1216 bytes
 * @param[out] sk secret key (seed), 32 bytes; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_xwing_keypair(const PQH_XWING_PARAMS *p, uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates (Encapsulate).
 *
 * @param p the algorithm's components
 * @param[out] ct ciphertext, 1120 bytes
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param pk public key, 1216 bytes
 * @return PQH_SUCCESS, or PQH_ERROR for a public key a component rejects (ML-KEM encapsulation
 *         key check; an X25519 key of small order) or a component failure.
 */
PQH_INTERNAL PQH_STATUS pqh_xwing_encaps(const PQH_XWING_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                         const uint8_t *pk);

/**
 * Decapsulates (Decapsulate): expands the seed and recovers the shared secret.
 *
 * @param p the algorithm's components
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param ct ciphertext, 1120 bytes
 * @param sk secret key (seed), 32 bytes
 * @return PQH_SUCCESS, or PQH_ERROR for an X25519 ciphertext of small order or a component
 *         failure; ML-KEM rejects implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_xwing_decaps(const PQH_XWING_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                                         const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the public key and ciphertext per component;
 * the seed and the shared secret whole.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_xwing_layout(const PQH_XWING_PARAMS *p, PQH_KEM_VALUE value,
                                   PQH_KEM_LAYOUT *out);

#endif /* PQH_XWING_H */
