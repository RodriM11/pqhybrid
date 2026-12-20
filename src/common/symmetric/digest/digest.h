/* SPDX-License-Identifier: Apache-2.0 */

/* Hash identifiers (docs/DESIGN.md, section 8), as used by HASH construction parameters, HMAC
 * and HKDF, and a one-shot hash by identifier. Internal; not installed.
 *
 * The functions of the symmetric layer return PQH_ERR_INVALID_ARG for a NULL buffer with a
 * non-zero length or an unknown identifier, PQH_ERR_NOT_INIT before PQH_init(), and PQH_ERROR
 * if the backend fails. */

#ifndef PQH_DIGEST_H
#define PQH_DIGEST_H

#include "../../internal.h"

typedef enum {
    PQH_HASH_SHA256,
    PQH_HASH_SHA384,
    PQH_HASH_SHA512,
    PQH_HASH_SHA3_256,
    PQH_HASH_SHA3_384,
    PQH_HASH_SHA3_512,
    PQH_HASH__COUNT
} PQH_HASH_ID;

/* Largest output of a PQH_HASH_ID. */
#define PQH_HASH_MAX_LEN 64

/* Output length of a hash, or 0 for an unknown identifier. */
PQH_INTERNAL size_t pqh_hash_len(PQH_HASH_ID h);

/* out = h(in); out has pqh_hash_len(h) bytes. */
PQH_INTERNAL PQH_STATUS pqh_hash(PQH_HASH_ID h, uint8_t *out, const uint8_t *in, size_t len);

#endif /* PQH_DIGEST_H */
