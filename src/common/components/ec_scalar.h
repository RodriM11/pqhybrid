/* SPDX-License-Identifier: Apache-2.0 */

/* Private keys of the NIST curves, independent of any backend: the group orders and the range
 * check of pqhybrid's private-key encoding, a fixed-length big-endian scalar in [1, n-1]
 * (docs/DESIGN.md, section 7.2), and the RFC 5915 ECPrivateKey framing that specifications use
 * for it. Used by the OpenSSL backend, by constructions that derive private keys (RandomScalar),
 * and by the LAMPS composite KEM and RFC 10073 signatures, whose ECDH and ECDSA keys share the
 * framing. Internal; not installed. */

#ifndef PQH_EC_SCALAR_H
#define PQH_EC_SCALAR_H

#include "../internal.h"

/* Orders n of P-256 and P-384 (FIPS 186-5, SP 800-186), big-endian. */
PQH_INTERNAL extern const uint8_t pqh_ec_order_p256[32];
PQH_INTERNAL extern const uint8_t pqh_ec_order_p384[48];

/**
 * Whether a scalar is a valid private key, 0 < d < n, in constant time in d.
 *
 * @param d big-endian scalar (secret), len bytes
 * @param n big-endian group order, len bytes
 * @param len length of both
 * @return 1 if d is in [1, n-1], 0 otherwise.
 */
PQH_INTERNAL int pqh_ec_scalar_in_range(const uint8_t *d, const uint8_t *n, size_t len);

/* The curves of the ECPrivateKey framing below. */
typedef enum { PQH_EC_P256, PQH_EC_P384 } PQH_EC_CURVE;

/* Length of the ECPrivateKey below for a scalar of scalar_len bytes (32: P-256, 48: P-384), for
 * size macros; pqh_ec_private_key_len() gives the same at run time. */
#define PQH_EC_PRIVATE_KEY_LEN(scalar_len) ((scalar_len) + ((scalar_len) == 32 ? 19 : 16))

/* Longest ECPrivateKey of the curves above (P-384). */
#define PQH_EC_PRIVATE_KEY_MAX PQH_EC_PRIVATE_KEY_LEN(48)

/**
 * Length of a private scalar's ECPrivateKey (RFC 5915): version 1, the scalar as an OCTET STRING
 * of the curve's length, the curve's OID as parameters, no public key. With these choices, the
 * DER encoding is the same for every key of the curve but for the scalar.
 *
 * @param curve the curve
 * @return 51 bytes for P-256, 64 for P-384.
 */
PQH_INTERNAL size_t pqh_ec_private_key_len(PQH_EC_CURVE curve);

/**
 * Encodes a private scalar as an ECPrivateKey.
 *
 * @param curve the curve
 * @param[out] out the ECPrivateKey, pqh_ec_private_key_len(curve) bytes
 * @param d the big-endian scalar, 32 bytes for P-256, 48 for P-384
 */
PQH_INTERNAL void pqh_ec_private_key_encode(PQH_EC_CURVE curve, uint8_t *out, const uint8_t *d);

/**
 * Decodes an ECPrivateKey: checks its exact framing (the only DER encoding of such a key with
 * this curve and no public key) and extracts the scalar. The framing is public, so the check need
 * not be constant-time; the scalar is only copied.
 *
 * @param curve the curve
 * @param[out] d the big-endian scalar, 32 bytes for P-256, 48 for P-384
 * @param in the ECPrivateKey, pqh_ec_private_key_len(curve) bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the framing differs.
 */
PQH_INTERNAL PQH_STATUS pqh_ec_private_key_decode(PQH_EC_CURVE curve, uint8_t *d,
                                                  const uint8_t *in);

#endif /* PQH_EC_SCALAR_H */
