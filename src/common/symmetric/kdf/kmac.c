/* SPDX-License-Identifier: Apache-2.0 */

/* KMAC: argument checks and compile-time dispatch to the symmetric backend. */

#include "kmac.h"

#if defined(PQH_SYMMETRIC_BACKEND_OPENSSL)
#define BACKEND(f) pqh_##f##_openssl
#else
#error "no symmetric backend selected (PQH_SYMMETRIC_BACKEND)"
#endif

PQH_STATUS pqh_kmac(PQH_KMAC_ID k, const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, const uint8_t *custom, size_t custom_len, uint8_t *out,
                    size_t out_len) {
    PQH_STATUS ret;

    if ((k != PQH_KMAC_128 && k != PQH_KMAC_256) || key == NULL || out == NULL || out_len == 0 ||
        (data == NULL && data_len > 0) || (custom == NULL && custom_len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    if (key_len < PQH_KMAC_MIN_KEY_LEN || key_len > PQH_KMAC_MAX_KEY_LEN ||
        custom_len > PQH_KMAC_MAX_CUSTOM_LEN) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    ret = BACKEND(kmac)(k, key, key_len, data, data_len, custom, custom_len, out, out_len);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(out, out_len);
    }
    return ret;
}
