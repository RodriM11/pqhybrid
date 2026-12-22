/* SPDX-License-Identifier: Apache-2.0 */

/* Private scalars of the NIST curves, independent of any backend: the group orders and the range
 * check of pqhybrid's private-key encoding, a fixed-length big-endian scalar in [1, n-1]
 * (docs/DESIGN.md, section 7.2). Used by the OpenSSL backend and by constructions that derive
 * private keys (RandomScalar). Internal; not installed. */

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

#endif /* PQH_EC_SCALAR_H */
