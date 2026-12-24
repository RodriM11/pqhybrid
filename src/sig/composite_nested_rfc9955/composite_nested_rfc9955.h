/* SPDX-License-Identifier: Apache-2.0 */

/* Composite signatures with strong nesting, pqhybrid-defined (docs/DESIGN.md, section 6.5;
 * docs/constructions/sig/composite_nested_rfc9955.md). Internal; names follow docs/DESIGN.md,
 * section 6.1.
 *
 * Components: any number of signature components, at least 2 and at least one of them PQ, in the
 * order the definition lists them (PQH_SLOT_LIST). With components 1 to n in that order:
 *
 *   pk  = pk_1 || ... || pk_n                       (each component's public key)
 *   sk  = sk_1 || ... || sk_n                       (each component's private key)
 *   M'  = Prefix || Label || len(ctx) || ctx || PH(M)
 *   sig = len_1 || sig_1 || ... || len_n || sig_n   (len_i: 4 bytes, big-endian)
 *
 * Component i signs M' || len_1 || sig_1 || ... || len_{i-1} || sig_{i-1}: M' followed by the
 * signature so far, so each component also signs the components before it (strong nesting); a
 * component with CTX_STR gets Label as its context.
 *
 * Both operations put M' and the signature side by side in one stack buffer, so that what
 * component i signs is one contiguous prefix of it; the buffer is bounded by the build's longest
 * signature (PQH_SIG_MAX_LENGTH_SIGNATURE). */

#ifndef PQH_COMPOSITE_NESTED_RFC9955_H
#define PQH_COMPOSITE_NESTED_RFC9955_H

#include "../common/sig_composite.h"
#include "../sig_internal.h"

typedef struct {
    size_t n;                          /* number of components */
    const PQH_SIG_COMP_ID *components; /* the components, in wire order */
    const uint8_t *label;              /* Label, the context of the components with CTX_STR */
    size_t label_len;
    PQH_HASH_ID prehash; /* PH */
} PQH_COMPOSITE_NESTED_RFC9955_PARAMS;

/* Longest context string (len(ctx) is one byte). */
#define PQH_COMPOSITE_NESTED_RFC9955_CTX_STR_MAX PQH_SIG_COMPOSITE_CTX_STR_MAX

/* One component's share of each size; the generator sums them over the components. */
#define PQH_COMPOSITE_NESTED_RFC9955_PK_PART(id) PQH_COMP_PK_LEN_##id
#define PQH_COMPOSITE_NESTED_RFC9955_SK_PART(id) PQH_COMP_SK_LEN_##id
#define PQH_COMPOSITE_NESTED_RFC9955_SIG_PART(id)                                                  \
    (PQH_SIG_COMPOSITE_LEN_BYTES + PQH_COMP_SIG_MAX_LEN_##id)

/* Check of one component: a signature component (scripts/generate.py checks the rest: at least
 * 2 components, at least one PQ, none twice). */
#define PQH_COMPOSITE_NESTED_RFC9955_CHECK(id)                                                     \
    _Static_assert(PQH_COMP_SIG_MAX_LEN_##id > 0,                                                  \
                   "composite_nested_rfc9955: components must be signatures")

/**
 * Generates a key pair: one key pair per component.
 *
 * @param p the algorithm's components and parameters
 * @param[out] pk public key, the components' public keys concatenated
 * @param[out] sk private key, the components' private keys concatenated; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_composite_nested_rfc9955_keypair(
    const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p, uint8_t *pk, uint8_t *sk);

/**
 * Signs: component i signs M' followed by the length-prefixed signatures of components 1 to
 * i-1, the components with CTX_STR with Label as their context.
 *
 * @param p the algorithm's components and parameters
 * @param[out] sig signature, at most the algorithm's length_signature; cleansed on failure
 * @param[out] sig_len its length; 0 on failure
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most PQH_COMPOSITE_NESTED_RFC9955_CTX_STR_MAX (checked by
 *        PQH_SIG_sign())
 * @param sk private key
 * @return PQH_SUCCESS, or PQH_ERROR if a component or the hash fails.
 */
PQH_INTERNAL PQH_STATUS pqh_composite_nested_rfc9955_sign(
    const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p, uint8_t *sig, size_t *sig_len, const uint8_t *m,
    size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);

/**
 * Verifies: checks the signature's length fields, then verifies every component i over M'
 * followed by the signature's bytes before component i's length field, each whatever the others
 * return.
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
PQH_INTERNAL PQH_STATUS pqh_composite_nested_rfc9955_verify(
    const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p, const uint8_t *m, size_t mlen, const uint8_t *sig,
    size_t sig_len, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

/**
 * Describes one value of the algorithm (sig_layout.h): one part per component, a signature part
 * being its length field and the component signature; every value is pqhybrid-defined.
 *
 * @param p the algorithm's components and parameters
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_composite_nested_rfc9955_layout(const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p,
                                                      PQH_SIG_VALUE value, PQH_LAYOUT *out);

#endif /* PQH_COMPOSITE_NESTED_RFC9955_H */
