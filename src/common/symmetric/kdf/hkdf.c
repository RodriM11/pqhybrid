/* SPDX-License-Identifier: Apache-2.0 */

/* HMAC and HKDF: argument checks and compile-time dispatch to the symmetric backend. */

#include "hkdf.h"

#if defined(PQH_SYMMETRIC_BACKEND_OPENSSL)
#define BACKEND(f) pqh_##f##_openssl
#else
#error "no symmetric backend selected (PQH_SYMMETRIC_BACKEND)"
#endif

/**
 * Checks common to HMAC and HKDF.
 *
 * @param h hash identifier; must be known
 * @param a first input; may be NULL only if a_len is 0
 * @param a_len its length
 * @param b second input; may be NULL only if b_len is 0
 * @param b_len its length
 * @param out output buffer; must not be NULL
 * @return PQH_SUCCESS, PQH_ERR_INVALID_ARG or PQH_ERR_NOT_INIT.
 */
static PQH_STATUS check(PQH_HASH_ID h, const uint8_t *a, size_t a_len, const uint8_t *b,
                        size_t b_len, const uint8_t *out) {
    if (pqh_hash_len(h) == 0 || out == NULL || (a == NULL && a_len > 0) ||
        (b == NULL && b_len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    return pqh_is_initialized() ? PQH_SUCCESS : PQH_ERR_NOT_INIT;
}

PQH_STATUS pqh_hmac(PQH_HASH_ID h, const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, uint8_t *out) {
    PQH_STATUS ret = check(h, key, key_len, data, data_len, out);

    return ret != PQH_SUCCESS ? ret : BACKEND(hmac)(h, key, key_len, data, data_len, out);
}

PQH_STATUS pqh_hkdf_extract(PQH_HASH_ID h, const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
                            size_t ikm_len, uint8_t *prk) {
    PQH_STATUS ret = check(h, salt, salt_len, ikm, ikm_len, prk);

    return ret != PQH_SUCCESS ? ret : BACKEND(hkdf_extract)(h, salt, salt_len, ikm, ikm_len, prk);
}

PQH_STATUS pqh_hkdf_expand(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len, const uint8_t *info,
                           size_t info_len, uint8_t *out, size_t out_len) {
    PQH_STATUS ret = check(h, prk, prk_len, info, info_len, out);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (out_len == 0 || out_len > 255 * pqh_hash_len(h) || prk_len < pqh_hash_len(h)) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = BACKEND(hkdf_expand)(h, prk, prk_len, info, info_len, out, out_len);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(out, out_len);
    }
    return ret;
}
