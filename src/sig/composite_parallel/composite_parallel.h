/* SPDX-License-Identifier: Apache-2.0 */

/* Composite signatures in parallel, pqhybrid-defined (docs/DESIGN.md, section 6.5;
 * docs/constructions/sig/composite_parallel.md). Internal; names follow docs/DESIGN.md,
 * section 6.1.
 *
 * Components, in order: the EC component (optional), ML-DSA, the other PQ signature.
 *
 *   pk  = pk_1 || ... || pk_n                       (each component's public key)
 *   sk  = sk_1 || ... || sk_n                       (each component's private key; ML-DSA
 *                                                    expanded, FIPS 204)
 *   M'  = Prefix || Label || len(ctx) || ctx || PH(M)
 *   sig = len_1 || sig_1 || ... || len_n || sig_n   (len_i: 4 bytes, big-endian)
 *
 * Every component signs M'; a component with CTX_STR (ML-DSA) gets Label as its context. */

#ifndef PQH_COMPOSITE_PARALLEL_H
#define PQH_COMPOSITE_PARALLEL_H

#include "../common/sig_composite.h"
#include "../sig_internal.h"

typedef struct {
    int has_classical;
    PQH_SIG_COMP_ID classical; /* ECDSA or EdDSA, if has_classical */
    PQH_SIG_COMP_ID mldsa;     /* ML-DSA */
    PQH_SIG_COMP_ID pq;        /* the other PQ signature */
    const uint8_t *label;      /* Label, the context of the components with CTX_STR */
    size_t label_len;
    PQH_HASH_ID prehash; /* PH */
} PQH_COMPOSITE_PARALLEL_PARAMS;

/* Longest context string (len(ctx) is one byte). */
#define PQH_COMPOSITE_PARALLEL_CTX_STR_MAX PQH_SIG_COMPOSITE_CTX_STR_MAX

/* Number of components: 2, or 3 with the EC component. */
#define PQH_COMPOSITE_PARALLEL_N(classical)                                                        \
    (2 + (PQH_COMP_FAMILY_##classical != PQH_COMP_FAMILY_NONE))

#define PQH_COMPOSITE_PARALLEL_PK_LEN(classical, mldsa, pq)                                        \
    (PQH_COMP_PK_LEN_##classical + PQH_COMP_PK_LEN_##mldsa + PQH_COMP_PK_LEN_##pq)
#define PQH_COMPOSITE_PARALLEL_SK_LEN(classical, mldsa, pq)                                        \
    (PQH_COMP_SK_LEN_##classical + PQH_COMP_SK_LEN_##mldsa + PQH_COMP_SK_LEN_##pq)
#define PQH_COMPOSITE_PARALLEL_SIG_LEN(classical, mldsa, pq)                                       \
    (PQH_SIG_COMPOSITE_LEN_BYTES * PQH_COMPOSITE_PARALLEL_N(classical) +                           \
     PQH_COMP_SIG_MAX_LEN_##classical + PQH_COMP_SIG_MAX_LEN_##mldsa + PQH_COMP_SIG_MAX_LEN_##pq)

/* Slot constraints of construction.def, and those beyond it: the EC component is FIPS 186-5
 * approved (ECDSA, EdDSA), which puts it first; the other PQ signature is not ML-DSA. NONE stands
 * for the empty classical slot. */
#define PQH_COMPOSITE_PARALLEL_CHECK(classical, mldsa, pq)                                         \
    _Static_assert(PQH_COMP_FAMILY_##classical == PQH_COMP_FAMILY_NONE ||                          \
                       PQH_COMP_FAMILY_##classical == PQH_FAMILY_ECDSA ||                          \
                       PQH_COMP_FAMILY_##classical == PQH_FAMILY_EDDSA,                            \
                   "composite_parallel: classical must be ECDSA, EdDSA or NONE");                  \
    _Static_assert(PQH_COMP_FAMILY_##mldsa == PQH_FAMILY_MLDSA &&                                  \
                       (PQH_COMP_FLAGS_##mldsa & PQH_COMP_F_CTX_STR),                              \
                   "composite_parallel: mldsa must be ML-DSA with contexts");                      \
    _Static_assert(PQH_COMP_ROLE_##pq == PQH_ROLE_PQ && PQH_COMP_FAMILY_##pq != PQH_FAMILY_MLDSA,  \
                   "composite_parallel: pq must be a PQ signature other than ML-DSA")

/**
 * Generates a key pair: one key pair per component.
 *
 * @param p the algorithm's components and parameters
 * @param[out] pk public key, the components' public keys concatenated
 * @param[out] sk private key, the components' private keys concatenated; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_composite_parallel_keypair(const PQH_COMPOSITE_PARALLEL_PARAMS *p,
                                                       uint8_t *pk, uint8_t *sk);

/**
 * Signs: every component signs M', the components with CTX_STR with Label as their context.
 *
 * @param p the algorithm's components and parameters
 * @param[out] sig signature, at most the algorithm's length_signature; cleansed on failure
 * @param[out] sig_len its length; 0 on failure
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most PQH_COMPOSITE_PARALLEL_CTX_STR_MAX (checked by
 *        PQH_SIG_sign())
 * @param sk private key
 * @return PQH_SUCCESS, or PQH_ERROR if a component or the hash fails.
 */
PQH_INTERNAL PQH_STATUS pqh_composite_parallel_sign(const PQH_COMPOSITE_PARALLEL_PARAMS *p,
                                                    uint8_t *sig, size_t *sig_len, const uint8_t *m,
                                                    size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                                    const uint8_t *sk);

/**
 * Verifies: splits the signature by its length fields, then verifies every component over M',
 * each whatever the others return.
 *
 * @param p the algorithm's components and parameters
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len its length, at most the algorithm's length_signature (checked by
 *        PQH_SIG_verify())
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @param pk public key
 * @return PQH_SUCCESS if every component verifies; PQH_ERR_VERIFY if one does not, or the
 *         signature is not a sequence of length-prefixed component signatures of valid lengths
 *         with nothing after the last; PQH_ERROR for an internal failure.
 */
PQH_INTERNAL PQH_STATUS pqh_composite_parallel_verify(const PQH_COMPOSITE_PARALLEL_PARAMS *p,
                                                      const uint8_t *m, size_t mlen,
                                                      const uint8_t *sig, size_t sig_len,
                                                      const uint8_t *ctx, size_t ctxlen,
                                                      const uint8_t *pk);

/**
 * Describes one value of the algorithm (sig_layout.h): one part per component, a signature part
 * being its length field and the component signature; every value is pqhybrid-defined.
 *
 * @param p the algorithm's components and parameters
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_composite_parallel_layout(const PQH_COMPOSITE_PARALLEL_PARAMS *p,
                                                PQH_SIG_VALUE value, PQH_LAYOUT *out);

#endif /* PQH_COMPOSITE_PARALLEL_H */
