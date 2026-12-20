/* SPDX-License-Identifier: Apache-2.0 */

/* KMAC128 and KMAC256 (NIST SP 800-185) with a fixed output length (docs/DESIGN.md,
 * section 8). Internal; not installed. Return values as described in digest.h; in addition,
 * PQH_ERR_INVALID_ARG for out_len of 0, and PQH_ERR_UNSUPPORTED for keys shorter than
 * PQH_KMAC_MIN_KEY_LEN or longer than PQH_KMAC_MAX_KEY_LEN bytes and customisation strings
 * longer than PQH_KMAC_MAX_CUSTOM_LEN bytes (limits of the OpenSSL backend). */

#ifndef PQH_KMAC_H
#define PQH_KMAC_H

#include "../../internal.h"

typedef enum { PQH_KMAC_128, PQH_KMAC_256 } PQH_KMAC_ID;

#define PQH_KMAC_MIN_KEY_LEN    4
#define PQH_KMAC_MAX_KEY_LEN    512
#define PQH_KMAC_MAX_CUSTOM_LEN 512

/* out = KMAC(key, data, out_len * 8, custom). */
PQH_INTERNAL PQH_STATUS pqh_kmac(PQH_KMAC_ID k, const uint8_t *key, size_t key_len,
                                 const uint8_t *data, size_t data_len, const uint8_t *custom,
                                 size_t custom_len, uint8_t *out, size_t out_len);

/* Backend implementation, selected by kmac.c. */
PQH_INTERNAL PQH_STATUS pqh_kmac_openssl(PQH_KMAC_ID k, const uint8_t *key, size_t key_len,
                                         const uint8_t *data, size_t data_len,
                                         const uint8_t *custom, size_t custom_len, uint8_t *out,
                                         size_t out_len);

#endif /* PQH_KMAC_H */
