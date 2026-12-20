/* SPDX-License-Identifier: Apache-2.0 */

/* Library initialisation, version and memory helpers. */

#include <stdlib.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/internal.h"

/* The concurrency test needs a threads library in the test binary, whatever PQH_THREADS
 * selected for the library itself. */
#if defined(PQH_TEST_HAVE_PTHREAD)
#include <pthread.h>

#define N_THREADS 8

/**
 * Thread body: one PQH_init() call.
 *
 * @param arg PQH_STATUS receiving the result
 * @return NULL.
 */
static void *init_thread(void *arg) {
    PQH_STATUS *ret = arg;
    *ret = PQH_init();
    return NULL;
}

/* Concurrent PQH_init() calls all succeed and initialise once. */
static void test_concurrent_init(void) {
    pthread_t threads[N_THREADS];
    PQH_STATUS rets[N_THREADS];

    for (int i = 0; i < N_THREADS; i++) {
        CHECK(pthread_create(&threads[i], NULL, init_thread, &rets[i]) == 0);
    }
    for (int i = 0; i < N_THREADS; i++) {
        pthread_join(threads[i], NULL);
        CHECK_EQ_INT(rets[i], PQH_SUCCESS);
    }
    CHECK(pqh_is_initialized());
    PQH_destroy();
}
#endif

/* PQH_init() is idempotent and PQH_destroy() undoes it. */
static void test_init(void) {
    CHECK(!pqh_is_initialized());
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK(pqh_is_initialized());
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS); /* idempotent */
    PQH_destroy();
    CHECK(!pqh_is_initialized());
    PQH_destroy(); /* destroying twice is harmless */
}

/* PQH_version() matches the configured version. */
static void test_version(void) {
    CHECK(strcmp(PQH_version(), PQH_VERSION_TEXT) == 0);
}

/* PQH_MEM_cleanse() and PQH_MEM_secure_free() clear memory and accept NULL. */
static void test_mem(void) {
    unsigned char buf[64];
    unsigned char *heap;

    memset(buf, 0xA5, sizeof(buf));
    PQH_MEM_cleanse(buf, 32);
    CHECK(pqh_all_zero(buf, 32));
    CHECK(buf[32] == 0xA5);    /* only len bytes are cleansed */
    PQH_MEM_cleanse(NULL, 16); /* no-op */
    PQH_MEM_cleanse(buf, 0);   /* no-op */

    heap = malloc(128);
    CHECK(heap != NULL);
    if (heap != NULL) {
        memset(heap, 0x5A, 128);
        PQH_MEM_secure_free(heap, 128);
    }
    PQH_MEM_secure_free(NULL, 128); /* no-op */
}

int main(void) {
    test_init();
#if defined(PQH_TEST_HAVE_PTHREAD)
    test_concurrent_init();
#endif
    test_version();
    test_mem();
    return TEST_RESULT();
}
