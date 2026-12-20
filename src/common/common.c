/* SPDX-License-Identifier: Apache-2.0 */

#include <stdatomic.h>

#include "internal.h"

/* Lock serialising PQH_init() and PQH_destroy(), selected at build time by PQH_THREADS:
 * a POSIX mutex, or a C11 atomic spin lock when no threads library is used. Initialisation is
 * rare and short, so spinning is acceptable in the C11 variant. */
#if defined(PQH_THREADS_PTHREAD)
#include <pthread.h>

static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;

static int lock_acquire(void) {
    return pthread_mutex_lock(&init_lock) == 0;
}

static void lock_release(void) {
    pthread_mutex_unlock(&init_lock);
}
#elif defined(PQH_THREADS_C11)
#if defined(__STDC_NO_ATOMICS__)
#error "PQH_THREADS=c11 requires C11 atomics"
#endif

static atomic_flag init_lock = ATOMIC_FLAG_INIT;

static int lock_acquire(void) {
    while (atomic_flag_test_and_set_explicit(&init_lock, memory_order_acquire)) {
    }
    return 1;
}

static void lock_release(void) {
    atomic_flag_clear_explicit(&init_lock, memory_order_release);
}
#else
#error "no synchronisation selected (PQH_THREADS)"
#endif

static atomic_int initialized = 0;

PQH_STATUS PQH_init(void) {
    if (!lock_acquire()) {
        return PQH_ERROR;
    }
    if (!atomic_load(&initialized)) {
        /* Backend initialisation is added here with the first backend. */
        atomic_store(&initialized, 1);
    }
    lock_release();
    return PQH_SUCCESS;
}

void PQH_destroy(void) {
    if (!lock_acquire()) {
        return;
    }
    if (atomic_load(&initialized)) {
        /* Backend cleanup is added here with the first backend. */
        atomic_store(&initialized, 0);
    }
    lock_release();
}

int pqh_is_initialized(void) {
    return atomic_load(&initialized);
}

const char *PQH_version(void) {
    return PQH_VERSION_TEXT;
}
