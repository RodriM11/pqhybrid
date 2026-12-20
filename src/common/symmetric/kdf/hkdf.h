/* SPDX-License-Identifier: Apache-2.0 */

/* HMAC (RFC 2104) and HKDF (RFC 5869) over a PQH_HASH_ID (docs/DESIGN.md, section 8).
 * Internal; not installed. Return values as described in digest.h; in addition, HKDF-Expand
 * returns PQH_ERR_INVALID_ARG for out_len of 0 or more than 255 * hash length. */

#ifndef PQH_HKDF_H
#define PQH_HKDF_H

#include "../digest/digest.h"

/* out = HMAC-h(key, data); out has pqh_hash_len(h) bytes. */
PQH_INTERNAL PQH_STATUS pqh_hmac(PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                                 const uint8_t *data, size_t data_len, uint8_t *out);

/* prk = HKDF-Extract(salt, ikm); prk has pqh_hash_len(h) bytes. An empty salt is the RFC 5869
 * default (a string of hash-length zeros). */
PQH_INTERNAL PQH_STATUS pqh_hkdf_extract(PQH_HASH_ID h, const uint8_t *salt, size_t salt_len,
                                         const uint8_t *ikm, size_t ikm_len, uint8_t *prk);

/* out = HKDF-Expand(prk, info, out_len). */
PQH_INTERNAL PQH_STATUS pqh_hkdf_expand(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                                        const uint8_t *info, size_t info_len, uint8_t *out,
                                        size_t out_len);

/* Backend implementations, selected by hkdf.c. */
PQH_INTERNAL PQH_STATUS pqh_hmac_openssl(PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                                         const uint8_t *data, size_t data_len, uint8_t *out);
PQH_INTERNAL PQH_STATUS pqh_hkdf_extract_openssl(PQH_HASH_ID h, const uint8_t *salt,
                                                 size_t salt_len, const uint8_t *ikm,
                                                 size_t ikm_len, uint8_t *prk);
PQH_INTERNAL PQH_STATUS pqh_hkdf_expand_openssl(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                                                const uint8_t *info, size_t info_len, uint8_t *out,
                                                size_t out_len);

#endif /* PQH_HKDF_H */
