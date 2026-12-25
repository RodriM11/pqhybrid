/* SPDX-License-Identifier: Apache-2.0 */

/* Shared parts of the composite signature constructions (docs/DESIGN.md, section 6.5): the
 * message representative of RFC 10073, section 3.2, which rfc10073, composite_parallel_rfc9955 and
 * composite_nested_rfc9955 sign, and the length-prefixed signature encoding of
 * composite_parallel_rfc9955 and composite_nested_rfc9955. Internal.
 *
 *   M'  = Prefix || Label || len(ctx) || ctx || PH(M)
 *   sig = len_1 || sig_1 || ... || len_n || sig_n      (len_i: 4 bytes, big-endian) */

#ifndef PQH_SIG_COMPOSITE_H
#define PQH_SIG_COMPOSITE_H

#include "../../common/component_sig/component_sig.h"
#include "../../common/symmetric/digest/digest.h"
#include "../sig_layout.h"

/* Length of the prefix of M' in every construction using it (RFC 10073: 32 bytes). */
#define PQH_SIG_COMPOSITE_PREFIX_LEN 32

/* Longest label: the label is also the context of the components with CTX_STR, at most 255
 * bytes (FIPS 204, FIPS 205). */
#define PQH_SIG_COMPOSITE_LABEL_MAX 255

/* Longest context string: len(ctx) is one byte. */
#define PQH_SIG_COMPOSITE_CTX_STR_MAX 255

/* Longest M'. */
#define PQH_SIG_COMPOSITE_MP_MAX                                                                   \
    (PQH_SIG_COMPOSITE_PREFIX_LEN + PQH_SIG_COMPOSITE_LABEL_MAX + 1 +                              \
     PQH_SIG_COMPOSITE_CTX_STR_MAX + PQH_HASH_MAX_LEN)

/* Length of each length field of a length-prefixed signature. */
#define PQH_SIG_COMPOSITE_LEN_BYTES 4

/**
 * Builds the message representative M' = Prefix || Label || len(ctx) || ctx || PH(M).
 *
 * @param[out] mp M', PQH_SIG_COMPOSITE_MP_MAX bytes
 * @param[out] mp_len its length
 * @param prefix the construction's prefix, PQH_SIG_COMPOSITE_PREFIX_LEN bytes
 * @param label the algorithm's label
 * @param label_len its length, at most PQH_SIG_COMPOSITE_LABEL_MAX
 * @param prehash PH
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most PQH_SIG_COMPOSITE_CTX_STR_MAX
 * @return PQH_SUCCESS, or PQH_ERROR for a label or context that is too long or a hash failure.
 */
PQH_INTERNAL PQH_STATUS pqh_sig_composite_message(uint8_t *mp, size_t *mp_len,
                                                  const uint8_t *prefix, const uint8_t *label,
                                                  size_t label_len, PQH_HASH_ID prehash,
                                                  const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                                  size_t ctxlen);

/**
 * Writes a length field of a length-prefixed signature.
 *
 * @param[out] out PQH_SIG_COMPOSITE_LEN_BYTES bytes
 * @param len the length, big-endian
 */
PQH_INTERNAL void pqh_sig_composite_put_len(uint8_t *out, size_t len);

/**
 * Checks that a signature is a length-prefixed sequence of component signatures: each length
 * field fits in what remains, each length lies within its component's signature lengths, and
 * nothing follows the last component signature. Strict; nothing is stored, so any number of
 * components is checked. Then pqh_sig_composite_next() walks the parts.
 *
 * @param comp the components, in wire order
 * @param n number of components
 * @param sig the signature
 * @param sig_len its length
 * @return PQH_SUCCESS, or PQH_ERR_VERIFY for a signature that is not so encoded.
 */
PQH_INTERNAL PQH_STATUS pqh_sig_composite_check(const PQH_SIG_COMP_ID *comp, size_t n,
                                                const uint8_t *sig, size_t sig_len);

/**
 * Reads the next part of a signature that pqh_sig_composite_check() accepted: the length field
 * at *at, and the component signature after it.
 *
 * @param sig the signature
 * @param[in,out] at where the part's length field starts; on return, where the next starts
 * @param[out] part the component signature
 * @param[out] part_len its length
 */
PQH_INTERNAL void pqh_sig_composite_next(const uint8_t *sig, size_t *at, const uint8_t **part,
                                         size_t *part_len);

/**
 * Generates a composite key pair: one key pair per component, each written at its offset, so the
 * public key is the components' public keys concatenated and the private key their private keys.
 *
 * @param comp the components, in wire order
 * @param n number of components
 * @param[out] pk public key
 * @param[out] sk private key; cleansed on failure
 * @return PQH_SUCCESS, or PQH_ERROR if a component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sig_composite_keypair(const PQH_SIG_COMP_ID *comp, size_t n,
                                                  uint8_t *pk, uint8_t *sk);

/**
 * Describes one value of a composite (sig_layout.h): one part per component, a signature part
 * being its length field and the component signature; every value is pqhybrid-defined.
 *
 * @param comp the components, in wire order
 * @param n number of components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_sig_composite_layout(const PQH_SIG_COMP_ID *comp, size_t n,
                                           PQH_SIG_VALUE value, PQH_LAYOUT *out);

#endif /* PQH_SIG_COMPOSITE_H */
