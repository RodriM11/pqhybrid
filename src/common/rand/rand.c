/* SPDX-License-Identifier: Apache-2.0 */

#include "rand.h"

#include "../log.h"

static PQH_STATUS (*test_override)(uint8_t *buf, size_t len) = NULL;

void pqh_rand_set_test_override(PQH_STATUS (*fn)(uint8_t *buf, size_t len)) {
    test_override = fn;
}

PQH_STATUS pqh_randombytes(uint8_t *buf, size_t len) {
    PQH_STATUS ret;

    if (buf == NULL && len > 0) {
        pqh_log_warn("rand", "NULL output buffer");
        return PQH_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return PQH_SUCCESS;
    }
    if (test_override != NULL) {
        ret = test_override(buf, len);
    } else {
#if defined(PQH_RAND_SOURCE_OPENSSL)
        ret = pqh_randombytes_openssl(buf, len);
#elif defined(PQH_RAND_SOURCE_SYSTEM)
        ret = pqh_randombytes_system(buf, len);
#else
#error "no random source selected (PQH_RAND_SOURCE)"
#endif
    }
    if (ret != PQH_SUCCESS) {
        pqh_log_error("rand", "random source failed (status %d, %zu bytes requested)", (int)ret,
                      len);
        PQH_MEM_cleanse(buf, len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}
