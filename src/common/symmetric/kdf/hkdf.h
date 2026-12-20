/* SPDX-License-Identifier: Apache-2.0 */

/* HMAC (RFC 2104) and HKDF (RFC 5869) over a PQH_HASH_ID (docs/DESIGN.md, section 8).
 * Internal; not installed. Return values as described in digest.h; in addition, HKDF-Expand
 * returns PQH_ERR_INVALID_ARG for out_len of 0 or more than 255 * hash length. */

#ifndef PQH_HKDF_H
#define PQH_HKDF_H

#include "../digest/digest.h"

/**
 * HMAC: out = HMAC-h(key, data).
 *
 * @param h hash identifier
 * @param key key; may be NULL if key_len is 0 (an empty key is valid)
 * @param key_len key length
 * @param data data; may be NULL if data_len is 0
 * @param data_len data length
 * @param[out] out MAC, pqh_hash_len(h) bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for an unknown hash or a NULL buffer; PQH_ERR_NOT_INIT
 *         before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hmac(PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                                 const uint8_t *data, size_t data_len, uint8_t *out);

/**
 * HKDF-Extract: prk = HMAC-h(salt, ikm).
 *
 * @param h hash identifier
 * @param salt salt; empty means the RFC 5869 default, hash-length zeros; may be NULL if
 *        salt_len is 0
 * @param salt_len salt length
 * @param ikm input keying material; may be NULL if ikm_len is 0
 * @param ikm_len its length
 * @param[out] prk pseudorandom key, pqh_hash_len(h) bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for an unknown hash or a NULL buffer; PQH_ERR_NOT_INIT
 *         before PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hkdf_extract(PQH_HASH_ID h, const uint8_t *salt, size_t salt_len,
                                         const uint8_t *ikm, size_t ikm_len, uint8_t *prk);

/**
 * HKDF-Expand: out = the first out_len bytes of T(1) || T(2) || ... (RFC 5869, section 2.3).
 * The output is cleansed on failure.
 *
 * @param h hash identifier
 * @param prk pseudorandom key, at least pqh_hash_len(h) bytes
 * @param prk_len its length
 * @param info context information; may be NULL if info_len is 0
 * @param info_len its length
 * @param[out] out output keying material
 * @param out_len its length, 1 to 255 * pqh_hash_len(h)
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for an unknown hash, a NULL buffer, a prk shorter than
 *         the hash or an out_len out of range; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if
 *         the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hkdf_expand(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                                        const uint8_t *info, size_t info_len, uint8_t *out,
                                        size_t out_len);

/**
 * OpenSSL implementation of pqh_hmac(), after its argument checks.
 *
 * @param h hash identifier
 * @param key key
 * @param key_len key length
 * @param data data
 * @param data_len data length
 * @param[out] out MAC
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hmac_openssl(PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                                         const uint8_t *data, size_t data_len, uint8_t *out);

/**
 * OpenSSL implementation of pqh_hkdf_extract(), after its argument checks.
 *
 * @param h hash identifier
 * @param salt salt
 * @param salt_len salt length (0: default salt)
 * @param ikm input keying material
 * @param ikm_len its length
 * @param[out] prk pseudorandom key
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hkdf_extract_openssl(PQH_HASH_ID h, const uint8_t *salt,
                                                 size_t salt_len, const uint8_t *ikm,
                                                 size_t ikm_len, uint8_t *prk);

/**
 * OpenSSL implementation of pqh_hkdf_expand(), after its argument checks.
 *
 * @param h hash identifier
 * @param prk pseudorandom key
 * @param prk_len its length
 * @param info context information
 * @param info_len its length
 * @param[out] out output keying material
 * @param out_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_hkdf_expand_openssl(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                                                const uint8_t *info, size_t info_len, uint8_t *out,
                                                size_t out_len);

#endif /* PQH_HKDF_H */
