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

/**
 * Output length of a hash.
 *
 * @param h hash identifier
 * @return The length in bytes, or 0 for an unknown identifier.
 */
PQH_INTERNAL size_t pqh_hash_len(PQH_HASH_ID h);

/**
 * One-shot hash by identifier: out = h(in).
 *
 * @param h hash identifier
 * @param[out] out digest, pqh_hash_len(h) bytes
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for an unknown identifier or a NULL buffer;
 *         PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hash(PQH_HASH_ID h, uint8_t *out, const uint8_t *in, size_t len);

#endif /* PQH_DIGEST_H */
