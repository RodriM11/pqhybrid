/* SPDX-License-Identifier: Apache-2.0 */

/* Composite ML-DSA of RFC 10073 (docs/constructions/sig/rfc10073.md). Internal; names follow
 * docs/DESIGN.md, section 6.1.
 *
 *   pk  = mldsaPK || tradPK                     (section 4.1)
 *   sk  = mldsaSeed (32) || tradSK              (section 4.2; tradSK: Ed25519 raw, ECDSA as an
 *                                                ECPrivateKey, RFC 5915)
 *   sig = mldsaSig || tradSig                   (section 4.3; ECDSA: DER Ecdsa-Sig-Value)
 *   M'  = Prefix || Label || len(ctx) || ctx || PH(M)   (section 3.2)
 *
 * ML-DSA signs M' with Label as its context; the traditional algorithm signs M'. */

#ifndef PQH_RFC10073_H
#define PQH_RFC10073_H

#include "../../common/component_sig/component_sig.h"
#include "../../common/components/ec_scalar.h"
#include "../../common/symmetric/digest/digest.h"
#include "../common/sig_composite.h"
#include "../sig_internal.h"

typedef struct {
    PQH_SIG_COMP_ID pq;        /* ML-DSA */
    PQH_SIG_COMP_ID classical; /* Ed25519, ECDSA P-256 or P-384 */
    const uint8_t *label;      /* Label (section 6), the ML-DSA context */
    size_t label_len;
    PQH_HASH_ID prehash; /* PH */
} PQH_RFC10073_PARAMS;

/* The ML-DSA seed (FIPS 204 xi). */
#define PQH_RFC10073_SEED_LEN 32

/* Longest label: the label is also ML-DSA's context, at most 255 bytes (FIPS 204), so no label
 * ML-DSA accepts is rejected. */
#define PQH_RFC10073_LABEL_MAX PQH_SIG_COMPOSITE_LABEL_MAX

/* Longest context string (section 2.2: len(ctx) is one byte). */
#define PQH_RFC10073_CTX_STR_MAX PQH_SIG_COMPOSITE_CTX_STR_MAX

/* tradSK: ECDSA private keys are ECPrivateKeys, others raw. */
#define PQH_RFC10073_TRAD_SK_LEN(classical)                                                        \
    (PQH_COMP_FAMILY_##classical == PQH_FAMILY_ECDSA                                               \
         ? PQH_EC_PRIVATE_KEY_LEN(PQH_COMP_SK_LEN_##classical)                                     \
         : PQH_COMP_SK_LEN_##classical)

#define PQH_RFC10073_PK_LEN(pq, classical) (PQH_COMP_PK_LEN_##pq + PQH_COMP_PK_LEN_##classical)
#define PQH_RFC10073_SK_LEN(pq, classical)                                                         \
    (PQH_RFC10073_SEED_LEN + PQH_RFC10073_TRAD_SK_LEN(classical))
#define PQH_RFC10073_SIG_LEN(pq, classical)                                                        \
    (PQH_COMP_SIG_MAX_LEN_##pq + PQH_COMP_SIG_MAX_LEN_##classical)

/* Slot constraints of construction.def, and the traditional components this construction
 * encodes. */
#define PQH_RFC10073_CHECK(pq, classical)                                                          \
    _Static_assert(PQH_COMP_FAMILY_##pq == PQH_FAMILY_MLDSA &&                                     \
                       (PQH_COMP_FLAGS_##pq & PQH_COMP_F_SEED_KEYGEN) &&                           \
                       (PQH_COMP_FLAGS_##pq & PQH_COMP_F_CTX_STR) &&                               \
                       PQH_COMP_SEED_LEN_##pq == PQH_RFC10073_SEED_LEN &&                          \
                       PQH_COMP_SIG_MIN_LEN_##pq == PQH_COMP_SIG_MAX_LEN_##pq,                     \
                   "rfc10073: pq must be ML-DSA with seed key generation and contexts");           \
    _Static_assert(PQH_COMP_##classical == PQH_COMP_ED25519 ||                                     \
                       PQH_COMP_##classical == PQH_COMP_ECDSA_P256_SHA256 ||                       \
                       PQH_COMP_##classical == PQH_COMP_ECDSA_P384_SHA384,                         \
                   "rfc10073: classical must be Ed25519 or ECDSA P-256/P-384")

/**
 * Generates a key pair (section 3.1): a random ML-DSA seed and its key pair, and a traditional
 * key pair.
 *
 * @param p the algorithm's components and parameters
 * @param[out] pk public key, mldsaPK || tradPK
 * @param[out] sk private key, mldsaSeed || tradSK; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if randomness or a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10073_keypair(const PQH_RFC10073_PARAMS *p, uint8_t *pk,
                                             uint8_t *sk);

/**
 * Signs (section 3.2): ML-DSA over M' with context Label, from the key pair the seed gives, and
 * the traditional algorithm over M'.
 *
 * @param p the algorithm's components and parameters
 * @param[out] sig signature, mldsaSig || tradSig, at most the algorithm's length_signature
 * @param[out] sig_len its length
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most PQH_RFC10073_CTX_STR_MAX (checked by PQH_SIG_sign())
 * @param sk private key
 * @return PQH_SUCCESS, or PQH_ERROR for a tradSK that is not the expected ECPrivateKey or a
 *         component failure.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10073_sign(const PQH_RFC10073_PARAMS *p, uint8_t *sig,
                                          size_t *sig_len, const uint8_t *m, size_t mlen,
                                          const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);

/**
 * Verifies (section 3.3): both components over M', each run whatever the other returns.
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
 * @return PQH_SUCCESS if both components verify; PQH_ERR_VERIFY if either does not, or the
 *         traditional signature's length is out of range; PQH_ERROR for an internal failure.
 */
PQH_INTERNAL PQH_STATUS pqh_rfc10073_verify(const PQH_RFC10073_PARAMS *p, const uint8_t *m,
                                            size_t mlen, const uint8_t *sig, size_t sig_len,
                                            const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

/**
 * Describes one value of the algorithm (sig_layout.h): one part per component.
 *
 * @param p the algorithm's components and parameters
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_rfc10073_layout(const PQH_RFC10073_PARAMS *p, PQH_SIG_VALUE value,
                                      PQH_LAYOUT *out);

#endif /* PQH_RFC10073_H */
