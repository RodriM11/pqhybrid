/* SPDX-License-Identifier: Apache-2.0 */

/* Generic hybrid KEMs of draft-irtf-cfrg-hybrid-kems-12, UG and CG frameworks
 * (docs/constructions/kem/cfrg_hybrid_kems_12.md). Internal; names follow docs/DESIGN.md,
 * section 6.1; the size and check macros take the slots (pq, classical), then the CHOICE
 * parameters (combiner, key_format).
 *
 *   ek = ek_PQ || ek_T,  ct = ct_PQ || ct_T,  ss = SHA3-256(combiner input), 32 bytes
 *   universal (UG): ss_PQ || ss_T || ct_PQ || ct_T || ek_PQ || ek_T || label
 *   C2PRI (CG):     ss_PQ || ss_T || ct_T || ek_T || label
 *   dk, SEED:     64-byte seed; SHAKE256(seed, 96) = seed_PQ (64) || seed_T (32), the PQ key pair
 *                 from seed_PQ (SEED_KEYGEN), the classical one from seed_T (RandomScalar)
 *   dk, EXPANDED: dk_PQ || ek_PQ || dk_T || ek_T, the PQ component's key pair and a group key
 *                 pair from RandomScalar over a random seed
 *   encapsulation: ephemeral sk_E = RandomScalar(random(32)) (prepareEncapsG) */

#ifndef PQH_CFRG_HYBRID_KEMS_12_H
#define PQH_CFRG_HYBRID_KEMS_12_H

#include "random_scalar.h"
#include "../kem_internal.h"

typedef enum {
    PQH_CFRG_HYBRID_KEMS_12_COMBINER_UNIVERSAL,
    PQH_CFRG_HYBRID_KEMS_12_COMBINER_C2PRI
} PQH_CFRG_HYBRID_KEMS_12_COMBINER;

typedef enum {
    PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED,
    PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_EXPANDED
} PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT;

typedef struct {
    PQH_KEM_COMP_ID pq;
    PQH_KEM_COMP_ID classical;
    const uint8_t *label;
    size_t label_len;
    PQH_CFRG_HYBRID_KEMS_12_COMBINER combiner;
    PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT key_format;
} PQH_CFRG_HYBRID_KEMS_12_PARAMS;

/* Seed decapsulation key: KEM_H.Nseed = max(KEM_PQ.Nseed, Group_T.Nseed) = 64. */
#define PQH_CFRG_HYBRID_KEMS_12_SEED_LEN 64

/* Bounds of the components this construction handles: ML-KEM-1024, HQC-5; X448, P-384. */
#define PQH_CFRG_HYBRID_KEMS_12_PQ_PK_MAX 7237
#define PQH_CFRG_HYBRID_KEMS_12_PQ_SK_MAX 3168
#define PQH_CFRG_HYBRID_KEMS_12_T_PK_MAX  97
#define PQH_CFRG_HYBRID_KEMS_12_T_SK_MAX  56
#define PQH_CFRG_HYBRID_KEMS_12_T_SS_MAX  56

#define PQH_CFRG_HYBRID_KEMS_12_PK_LEN(pq, classical, combiner, key_format)                        \
    (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_CFRG_HYBRID_KEMS_12_CT_LEN(pq, classical, combiner, key_format)                        \
    (PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_CFRG_HYBRID_KEMS_12_SS_LEN(pq, classical, combiner, key_format) 32
#define PQH_CFRG_HYBRID_KEMS_12_SK_LEN(pq, classical, combiner, key_format)                        \
    PQH_CFRG_HYBRID_KEMS_12_SK_LEN_##key_format(pq, classical)
#define PQH_CFRG_HYBRID_KEMS_12_SK_LEN_SEED(pq, classical) PQH_CFRG_HYBRID_KEMS_12_SEED_LEN
#define PQH_CFRG_HYBRID_KEMS_12_SK_LEN_EXPANDED(pq, classical)                                     \
    (PQH_COMP_SK_LEN_##pq + PQH_COMP_PK_LEN_##pq + PQH_COMP_SK_LEN_##classical +                   \
     PQH_COMP_PK_LEN_##classical)

/* Flags each CHOICE value requires of the PQ component (as PQH_PARAM_REQUIRES in
 * construction.def). */
#define PQH_CFRG_HYBRID_KEMS_12_NEEDS_UNIVERSAL 0u
#define PQH_CFRG_HYBRID_KEMS_12_NEEDS_C2PRI     PQH_COMP_F_C2PRI
#define PQH_CFRG_HYBRID_KEMS_12_NEEDS_SEED      PQH_COMP_F_SEED_KEYGEN
#define PQH_CFRG_HYBRID_KEMS_12_NEEDS_EXPANDED  0u

/* Slot and parameter constraints of construction.def. */
#define PQH_CFRG_HYBRID_KEMS_12_CHECK(pq, classical, combiner, key_format)                         \
    _Static_assert(PQH_COMP_ROLE_##pq == PQH_ROLE_PQ && PQH_COMP_SS_LEN_##pq == 32 &&              \
                       PQH_COMP_PK_LEN_##pq <= PQH_CFRG_HYBRID_KEMS_12_PQ_PK_MAX &&                \
                       PQH_COMP_SK_LEN_##pq <= PQH_CFRG_HYBRID_KEMS_12_PQ_SK_MAX,                  \
                   "cfrg_hybrid_kems_12: pq must be a PQ KEM with a 32-byte shared secret");       \
    _Static_assert((PQH_COMP_FAMILY_##classical == PQH_FAMILY_XDH ||                               \
                    PQH_COMP_FAMILY_##classical == PQH_FAMILY_ECDH) &&                             \
                       (PQH_COMP_FLAGS_##classical & PQH_COMP_F_PK_FROM_SK) &&                     \
                       (PQH_COMP_FLAGS_##classical & PQH_COMP_F_ENCAPS_DERAND) &&                  \
                       PQH_COMP_COINS_LEN_##classical == PQH_COMP_SK_LEN_##classical &&            \
                       PQH_COMP_SS_LEN_##classical >= 32 &&                                        \
                       PQH_COMP_PK_LEN_##classical <= PQH_CFRG_HYBRID_KEMS_12_T_PK_MAX &&          \
                       PQH_COMP_SK_LEN_##classical <= PQH_CFRG_HYBRID_KEMS_12_T_SK_MAX,            \
                   "cfrg_hybrid_kems_12: classical must be a nominal group (XDH or ECDH)");        \
    _Static_assert((PQH_COMP_FLAGS_##pq & PQH_CFRG_HYBRID_KEMS_12_NEEDS_##combiner) ==             \
                       PQH_CFRG_HYBRID_KEMS_12_NEEDS_##combiner,                                   \
                   "cfrg_hybrid_kems_12: the C2PRI combiner needs a C2PRI PQ KEM");                \
    _Static_assert(                                                                                \
        (PQH_COMP_FLAGS_##pq & PQH_CFRG_HYBRID_KEMS_12_NEEDS_##key_format) ==                      \
                PQH_CFRG_HYBRID_KEMS_12_NEEDS_##key_format &&                                      \
            (PQH_CFRG_HYBRID_KEMS_12_NEEDS_##key_format == 0u || PQH_COMP_SEED_LEN_##pq == 64),    \
        "cfrg_hybrid_kems_12: the seed format needs a 64-byte PQ seed key generation")

/**
 * Generates a key pair (GenerateKeyPair). Seed format: a random 64-byte seed and its encapsulation
 * key. Expanded format: the PQ component's key pair and RandomScalar over a random seed_T.
 *
 * @param p the algorithm's components and parameters
 * @param[out] pk encapsulation key, PQH_CFRG_HYBRID_KEMS_12_PK_LEN bytes
 * @param[out] sk decapsulation key, PQH_CFRG_HYBRID_KEMS_12_SK_LEN bytes; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness, SHAKE256, RandomScalar or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_cfrg_hybrid_kems_12_keypair(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p,
                                                        uint8_t *pk, uint8_t *sk);

/**
 * Derives the key pair of a seed (DeriveKeyPair, seed format only): expandDecapsKeyG.
 *
 * @param p the algorithm's components and parameters; key_format must be SEED
 * @param seed decapsulation key, PQH_CFRG_HYBRID_KEMS_12_SEED_LEN bytes
 * @param[out] pk encapsulation key, PQH_CFRG_HYBRID_KEMS_12_PK_LEN bytes
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for the expanded format; PQH_ERROR if SHAKE256,
 *         RandomScalar or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_cfrg_hybrid_kems_12_derive_key_pair(
    const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, const uint8_t *seed, uint8_t *pk);

/**
 * Encapsulates (Encaps): the PQ component's encapsulation, and for the group an ephemeral
 * sk_E = RandomScalar(random(32)), and the classical component's encaps_derand with sk_E as its
 * coins: ct_T = sk_E·G and ss_T = sk_E·ek_T (prepareEncapsG); then the combiner.
 *
 * @param p the algorithm's components and parameters
 * @param[out] ct ciphertext, PQH_CFRG_HYBRID_KEMS_12_CT_LEN bytes
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param pk encapsulation key, PQH_CFRG_HYBRID_KEMS_12_PK_LEN bytes
 * @return PQH_SUCCESS, or PQH_ERROR for a key a component rejects (ML-KEM encapsulation key
 *         check, an invalid EC point, an all-zero X25519/X448 secret) or a component failure.
 */
PQH_INTERNAL PQH_STATUS pqh_cfrg_hybrid_kems_12_encaps(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p,
                                                       uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates (Decaps): recovers the component keys (seed format: expands the seed), runs both
 * components on their part of the ciphertext and combines their secrets.
 *
 * @param p the algorithm's components and parameters
 * @param[out] ss shared secret, 32 bytes; cleansed on failure
 * @param ct ciphertext, PQH_CFRG_HYBRID_KEMS_12_CT_LEN bytes
 * @param sk decapsulation key, PQH_CFRG_HYBRID_KEMS_12_SK_LEN bytes
 * @return PQH_SUCCESS, or PQH_ERROR for a classical ciphertext the component rejects (invalid EC
 *         point, all-zero X25519/X448 secret) or a component failure; the PQ KEM rejects
 *         implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_cfrg_hybrid_kems_12_decaps(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p,
                                                       uint8_t *ss, const uint8_t *ct,
                                                       const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the encapsulation key and ciphertext per
 * component, the shared secret whole; the decapsulation key whole (seed format) or per
 * component (expanded format).
 *
 * @param p the algorithm's components and parameters
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_cfrg_hybrid_kems_12_layout(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p,
                                                 PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);

#endif /* PQH_CFRG_HYBRID_KEMS_12_H */
