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

/**
 * KMAC: out = KMAC(key, data, 8 * out_len, custom). The output length is an input of KMAC, so a
 * shorter output is not a prefix of a longer one. The output is cleansed on failure.
 *
 * @param k PQH_KMAC_128 or PQH_KMAC_256
 * @param key key, PQH_KMAC_MIN_KEY_LEN to PQH_KMAC_MAX_KEY_LEN bytes
 * @param key_len key length
 * @param data data; may be NULL if data_len is 0
 * @param data_len data length
 * @param custom customisation string S; may be NULL if custom_len is 0
 * @param custom_len its length, at most PQH_KMAC_MAX_CUSTOM_LEN
 * @param[out] out output
 * @param out_len output length, at least 1
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for an unknown k, a NULL buffer or out_len 0;
 *         PQH_ERR_UNSUPPORTED for a key or customisation string outside the limits;
 *         PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_kmac(PQH_KMAC_ID k, const uint8_t *key, size_t key_len,
                                 const uint8_t *data, size_t data_len, const uint8_t *custom,
                                 size_t custom_len, uint8_t *out, size_t out_len);

/**
 * OpenSSL implementation of pqh_kmac(), after its argument checks.
 *
 * @param k PQH_KMAC_128 or PQH_KMAC_256
 * @param key key
 * @param key_len key length
 * @param data data
 * @param data_len data length
 * @param custom customisation string
 * @param custom_len its length
 * @param[out] out output
 * @param out_len output length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_kmac_openssl(PQH_KMAC_ID k, const uint8_t *key, size_t key_len,
                                         const uint8_t *data, size_t data_len,
                                         const uint8_t *custom, size_t custom_len, uint8_t *out,
                                         size_t out_len);

#endif /* PQH_KMAC_H */
