/* SPDX-License-Identifier: Apache-2.0 */

/* KMAC through OpenSSL's EVP_MAC, prefetched from pqhybrid's library context. */

#include <openssl/core_names.h>

#include "../../../backend/openssl_helpers.h"
#include "../kmac.h"

/* KMAC with the prefetched EVP_MAC; output length and customisation set before the key. */
PQH_STATUS pqh_kmac_openssl(PQH_KMAC_ID k, const uint8_t *key, size_t key_len, const uint8_t *data,
                            size_t data_len, const uint8_t *custom, size_t custom_len, uint8_t *out,
                            size_t out_len) {
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[3], *p = params;
    size_t written = 0;
    int ok;

    *p++ = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_len);
    if (custom_len > 0) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, (void *)(uintptr_t)custom,
                                                 custom_len);
    }
    *p = OSSL_PARAM_construct_end();
    pqh_openssl_err_mark();
    ctx = EVP_MAC_CTX_new(
        pqh_openssl_mac(k == PQH_KMAC_128 ? PQH_OSSL_MAC_KMAC128 : PQH_OSSL_MAC_KMAC256));
    /* The output size must be set before the key: it is part of KMAC's input. */
    ok = ctx != NULL && EVP_MAC_CTX_set_params(ctx, params) == 1 &&
         EVP_MAC_init(ctx, key, key_len, NULL) == 1 && EVP_MAC_update(ctx, data, data_len) == 1 &&
         EVP_MAC_final(ctx, out, &written, out_len) == 1 && written == out_len;
    EVP_MAC_CTX_free(ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("KMAC");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}
