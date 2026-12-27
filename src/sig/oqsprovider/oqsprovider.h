/* SPDX-License-Identifier: Apache-2.0 */

/* The hybrid signatures of oqs-provider (docs/constructions/sig/oqsprovider.md). Internal; names
 * follow docs/DESIGN.md, section 6.1. A KEM construction has the same name, so the functions take
 * the prefix pqh_oqsprovider_sig and the types and macros PQH_OQSPROVIDER_SIG
 * (scripts/generate.py).
 *
 * With L(x) the length of x as 4 bytes big-endian:
 *
 *   pk  = L(classical pk) || classical pk (uncompressed point) || PQ pk
 *   sk  = L(classical sk) || classical sk || PQ sk
 *   sig = L(classical sig) || classical sig (DER) || PQ sig
 *
 * The classical secret key is an ECPrivateKey (RFC 5915, DER) with the curve's OID and the public
 * key, as OpenSSL's i2d_PrivateKey() writes it. Both components sign the message itself: ECDSA
 * hashes it with its component's hash, and the PQ scheme signs it with the context string, if
 * any. The length fields of the keys are fixed for each algorithm; the signature's gives the
 * length of the ECDSA signature, which varies. */

#ifndef PQH_OQSPROVIDER_SIG_H
#define PQH_OQSPROVIDER_SIG_H

#include "../../common/component_sig/component_sig.h"
#include "../../common/components/ec_scalar.h"
#include "../sig_internal.h"
#include "../sig_layout.h"

typedef struct {
    PQH_SIG_COMP_ID classical; /* ECDSA P-256 or P-384 */
    PQH_SIG_COMP_ID pq;
} PQH_OQSPROVIDER_SIG_PARAMS;

/* Length of each length field. */
#define PQH_OQSPROVIDER_SIG_LEN_FIELD 4

/* Longest context string, for PQ components that take one (FIPS 204: 255 bytes). */
#define PQH_OQSPROVIDER_SIG_CTX_LEN 255

#define PQH_OQSPROVIDER_SIG_PK_LEN(classical, pq)                                                  \
    (PQH_OQSPROVIDER_SIG_LEN_FIELD + PQH_COMP_PK_LEN_##classical + PQH_COMP_PK_LEN_##pq)
#define PQH_OQSPROVIDER_SIG_SK_LEN(classical, pq)                                                  \
    (PQH_OQSPROVIDER_SIG_LEN_FIELD + PQH_EC_PRIVATE_KEY_WITH_PK_LEN(PQH_COMP_SK_LEN_##classical) + \
     PQH_COMP_SK_LEN_##pq)
#define PQH_OQSPROVIDER_SIG_SIG_LEN(classical, pq)                                                 \
    (PQH_OQSPROVIDER_SIG_LEN_FIELD + PQH_COMP_SIG_MAX_LEN_##classical + PQH_COMP_SIG_MAX_LEN_##pq)

/* Context strings (CTX_FROM_PQ): those of the PQ component, or none. */
#define PQH_OQSPROVIDER_SIG_CTX_STR_MAX_FOR(classical, pq)                                         \
    ((PQH_COMP_FLAGS_##pq & PQH_COMP_F_CTX_STR) ? PQH_OQSPROVIDER_SIG_CTX_LEN : 0)

/* Slot constraints of construction.def, and the classical components this construction encodes. */
#define PQH_OQSPROVIDER_SIG_CHECK(classical, pq)                                                   \
    _Static_assert(PQH_COMP_##classical == PQH_COMP_ECDSA_P256_SHA256 ||                           \
                       PQH_COMP_##classical == PQH_COMP_ECDSA_P384_SHA384,                         \
                   "oqsprovider: classical must be ECDSA P-256 or P-384");                         \
    _Static_assert(PQH_COMP_ROLE_##pq == PQH_ROLE_PQ, "oqsprovider: pq must be a PQ signature")

/**
 * Generates a key pair: one per component.
 *
 * @param p the algorithm's components
 * @param[out] pk public key, PQH_OQSPROVIDER_SIG_PK_LEN bytes
 * @param[out] sk secret key, PQH_OQSPROVIDER_SIG_SK_LEN bytes; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_sig_keypair(const PQH_OQSPROVIDER_SIG_PARAMS *p,
                                                    uint8_t *pk, uint8_t *sk);

/**
 * Signs: ECDSA over the message, then the PQ scheme over the message with the context string.
 *
 * @param p the algorithm's components
 * @param[out] sig signature, at most the algorithm's length_signature
 * @param[out] sig_len its length; 0 on failure
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most the algorithm's length_ctx_str_max (checked by
 *        PQH_SIG_sign())
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR for a secret key whose length field is not the classical
 *         secret key's length, an ECPrivateKey not in the exact encoding above or whose public
 *         key is not the scalar's, or a component failure.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_sig_sign(const PQH_OQSPROVIDER_SIG_PARAMS *p, uint8_t *sig,
                                                 size_t *sig_len, const uint8_t *m, size_t mlen,
                                                 const uint8_t *ctx, size_t ctxlen,
                                                 const uint8_t *sk);

/**
 * Verifies both component signatures, each whatever the other returns.
 *
 * @param p the algorithm's components
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len its length, at most the algorithm's length_signature (checked by
 *        PQH_SIG_verify())
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @param pk public key
 * @return PQH_SUCCESS if both verify; PQH_ERR_VERIFY if either does not, if the signature's
 *         length field is outside the ECDSA signature's range or leaves a PQ signature of another
 *         length, or if the public key's length field is not the classical public key's length;
 *         PQH_ERROR for an internal failure.
 */
PQH_INTERNAL PQH_STATUS pqh_oqsprovider_sig_verify(const PQH_OQSPROVIDER_SIG_PARAMS *p,
                                                   const uint8_t *m, size_t mlen,
                                                   const uint8_t *sig, size_t sig_len,
                                                   const uint8_t *ctx, size_t ctxlen,
                                                   const uint8_t *pk);

/**
 * Describes one value of the algorithm (sig_layout.h): the length field, then the classical and
 * the PQ component.
 *
 * @param p the algorithm's components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_oqsprovider_sig_layout(const PQH_OQSPROVIDER_SIG_PARAMS *p,
                                             PQH_SIG_VALUE value, PQH_LAYOUT *out);

#endif /* PQH_OQSPROVIDER_SIG_H */
