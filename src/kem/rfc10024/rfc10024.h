/* SPDX-License-Identifier: Apache-2.0 */

/* RFC 10024 hybrid groups for TLS 1.3 (docs/constructions/kem/rfc10024.md). Internal; the
 * conventions of the names below are those of docs/DESIGN.md, section 6.1.
 *
 * Wire order (RFC 10024, section 4): the ML-KEM part first when the classical part is X25519
 * (X25519MLKEM768), the ECDH part first for the NIST curves (SecP256r1MLKEM768,
 * SecP384r1MLKEM1024). Public key = client key share, ciphertext = server key share, shared
 * secret = the component secrets in the same order; the secret key (pqhybrid-defined) is the
 * component secret keys in that order, ML-KEM in expanded form. */

#ifndef PQH_RFC10024_H
#define PQH_RFC10024_H

#include "../common/kem_concat.h"
#include "../kem_internal.h"

typedef struct {
    PQH_KEM_COMP_ID pq;        /* ML-KEM */
    PQH_KEM_COMP_ID classical; /* X25519 or ECDH */
} PQH_RFC10024_PARAMS;

/* Sizes: the components' sizes added up (wire order does not change them). */
#define PQH_RFC10024_PK_LEN(pq, classical) (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_RFC10024_SK_LEN(pq, classical) (PQH_COMP_SK_LEN_##pq + PQH_COMP_SK_LEN_##classical)
#define PQH_RFC10024_CT_LEN(pq, classical) (PQH_COMP_CT_LEN_##pq + PQH_COMP_CT_LEN_##classical)
#define PQH_RFC10024_SS_LEN(pq, classical) (PQH_COMP_SS_LEN_##pq + PQH_COMP_SS_LEN_##classical)

/* Slot constraints of construction.def. */
#define PQH_RFC10024_CHECK(pq, classical)                                                          \
    _Static_assert(PQH_COMP_FAMILY_##pq == PQH_FAMILY_MLKEM, "rfc10024: pq must be ML-KEM");       \
    _Static_assert(PQH_COMP_ROLE_##classical == PQH_ROLE_CLASSICAL,                                \
                   "rfc10024: classical must be a classical component");                           \
    _Static_assert(PQH_COMP_FAMILY_##classical == PQH_FAMILY_XDH ||                                \
                       PQH_COMP_FAMILY_##classical == PQH_FAMILY_ECDH,                             \
                   "rfc10024: classical must be X25519 or ECDH")

/**
 * Generates a key pair (RFC 10024, section 4.1).
 *
 * @param p the algorithm's components
 * @param[out] pk client key share, PQH_RFC10024_PK_LEN bytes
 * @param[out] sk secret key, PQH_RFC10024_SK_LEN bytes; cleansed on failure
 * @return PQH_SUCCESS, or a component's failure status.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10024_keypair(const PQH_RFC10024_PARAMS *p, uint8_t *pk,
                                             uint8_t *sk);

/**
 * Encapsulates to a client key share (RFC 10024, sections 4.2-4.3).
 *
 * @param p the algorithm's components
 * @param[out] ct server key share, PQH_RFC10024_CT_LEN bytes
 * @param[out] ss shared secret, PQH_RFC10024_SS_LEN bytes; cleansed on failure
 * @param pk client key share, PQH_RFC10024_PK_LEN bytes
 * @return PQH_SUCCESS, or PQH_ERROR for a key share a component rejects (ML-KEM encapsulation key
 *         check, EC point validation, all-zero X25519 secret).
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10024_encaps(const PQH_RFC10024_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                            const uint8_t *pk);

/**
 * Decapsulates a server key share (RFC 10024, section 4.3).
 *
 * @param p the algorithm's components
 * @param[out] ss shared secret, PQH_RFC10024_SS_LEN bytes; cleansed on failure
 * @param ct server key share, PQH_RFC10024_CT_LEN bytes
 * @param sk secret key, PQH_RFC10024_SK_LEN bytes
 * @return PQH_SUCCESS, or PQH_ERROR for a key share a component rejects (EC point validation,
 *         all-zero X25519 secret); ML-KEM rejects implicitly.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10024_decaps(const PQH_RFC10024_PARAMS *p, uint8_t *ss,
                                            const uint8_t *ct, const uint8_t *sk);

/**
 * Describes one value of the algorithm (kem_layout.h): the concatenation, in the wire order.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_rfc10024_layout(const PQH_RFC10024_PARAMS *p, PQH_KEM_VALUE value,
                                      PQH_KEM_LAYOUT *out);

#endif /* PQH_RFC10024_H */
