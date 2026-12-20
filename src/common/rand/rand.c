/* SPDX-License-Identifier: Apache-2.0 */

#include "rand.h"

static PQH_STATUS (*test_override)(uint8_t *buf, size_t len) = NULL;

void pqh_rand_set_test_override(PQH_STATUS (*fn)(uint8_t *buf, size_t len)) {
    test_override = fn;
}

PQH_STATUS pqh_randombytes(uint8_t *buf, size_t len) {
    PQH_STATUS ret;

    if (buf == NULL && len > 0) {
        return PQH_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return PQH_SUCCESS;
    }
    if (test_override != NULL) {
        ret = test_override(buf, len);
    } else {
#if defined(PQH_RAND_SOURCE_SYSTEM)
        ret = pqh_randombytes_system(buf, len);
#else
#error "no random source selected (PQH_RAND_SOURCE)"
#endif
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(buf, len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}
