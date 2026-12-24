/* SPDX-License-Identifier: Apache-2.0 */

/* Generic concatenation hybrids of RFC 9954 (docs/constructions/kem/rfc9954.md). Internal; names
 * follow docs/DESIGN.md, section 6.1.
 *
 * Components: any number of KEM components, at least 2 and at least one of them PQ, in the order
 * the definition lists them (PQH_SLOT_LIST). That is the wire order, the same in the public key
 * (client key share), the ciphertext (server key share) and the shared secret; the secret key
 * (pqhybrid-defined) is the component secret keys in that order, ML-KEM in expanded form. */

#ifndef PQH_RFC9954_H
#define PQH_RFC9954_H

#include "../common/kem_concat.h"
#include "../kem_internal.h"

typedef struct {
    size_t n;                          /* number of components */
    const PQH_KEM_COMP_ID *components; /* the components, in wire order */
} PQH_RFC9954_PARAMS;

/* One component's share of each size; the generator sums them over the components. */
#define PQH_RFC9954_PK_PART(id) PQH_COMP_PK_LEN_##id
#define PQH_RFC9954_SK_PART(id) PQH_COMP_SK_LEN_##id
#define PQH_RFC9954_CT_PART(id) PQH_COMP_CT_LEN_##id
#define PQH_RFC9954_SS_PART(id) PQH_COMP_SS_LEN_##id

/* Check of one component: a KEM component (scripts/generate.py checks the rest: at least 2
 * components, at least one PQ, none twice). */
#define PQH_RFC9954_CHECK(id)                                                                      \
    _Static_assert(PQH_COMP_SS_LEN_##id > 0, "rfc9954: components must be KEMs")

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
