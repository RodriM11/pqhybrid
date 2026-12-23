/* SPDX-License-Identifier: Apache-2.0 */

/* Component metadata types (docs/DESIGN.md, section 7). Internal; not installed.
 * The component IDs and their metadata are generated from components.def into comp_ids.{h,c}. */

#ifndef PQH_COMPONENTS_H
#define PQH_COMPONENTS_H

#include "../internal.h"

typedef enum { PQH_ROLE_CLASSICAL, PQH_ROLE_PQ } PQH_ROLE;

/* Component flags (section 7.3.1). */
#define PQH_COMP_F_SEED_KEYGEN   0x1u  /* standard defines key generation from a seed */
#define PQH_COMP_F_CTX_STR       0x2u  /* signature component accepts context strings natively */
#define PQH_COMP_F_VARLEN_SIG    0x4u  /* signature length varies between sig_min_len and max */
#define PQH_COMP_F_PK_FROM_SK    0x8u  /* the public key can be computed from the private key */
#define PQH_COMP_F_C2PRI         0x10u /* PQ KEM shown ciphertext second-preimage resistant */
#define PQH_COMP_F_ENCAPS_DERAND 0x20u /* KEM encapsulation with caller-given randomness */

#include "comp_ids.h"

typedef struct {
    const char *name;
    PQH_ROLE role;
    PQH_FAMILY family;
    size_t pk_len, sk_len, ct_len, ss_len;
    size_t seed_len;  /* SEED_KEYGEN only, else 0 */
    size_t coins_len; /* ENCAPS_DERAND only, else 0: randomness of encaps_derand */
    uint32_t flags;
} PQH_KEM_COMP_META;

typedef struct {
    const char *name;
    PQH_ROLE role;
    PQH_FAMILY family;
    size_t pk_len, sk_len;
    size_t sig_min_len; /* equal to sig_max_len unless VARLEN_SIG */
    size_t sig_max_len;
    size_t seed_len; /* SEED_KEYGEN only, else 0 */
    uint32_t flags;
} PQH_SIG_COMP_META;

/**
 * Metadata of a KEM component.
 *
 * @param id component identifier
 * @return The metadata (static), or NULL for an out-of-range identifier.
 */
PQH_INTERNAL const PQH_KEM_COMP_META *pqh_kem_comp_meta(PQH_KEM_COMP_ID id);

/**
 * Metadata of a signature component.
 *
 * @param id component identifier
 * @return The metadata (static), or NULL for an out-of-range identifier.
 */
PQH_INTERNAL const PQH_SIG_COMP_META *pqh_sig_comp_meta(PQH_SIG_COMP_ID id);

#endif /* PQH_COMPONENTS_H */
