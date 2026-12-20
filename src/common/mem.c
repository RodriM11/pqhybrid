/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include <pqhybrid/common.h>

/* Calling memset through a volatile function pointer prevents the compiler from removing the
 * call as a dead store, on every supported platform. */
static void *(*const volatile pqh_memset_v)(void *, int, size_t) = memset;

void PQH_MEM_cleanse(void *p, size_t len) {
    if (p != NULL && len > 0) {
        pqh_memset_v(p, 0, len);
    }
}

void PQH_MEM_secure_free(void *p, size_t len) {
    if (p != NULL) {
        PQH_MEM_cleanse(p, len);
        free(p);
    }
}
