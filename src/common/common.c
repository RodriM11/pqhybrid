/* SPDX-License-Identifier: Apache-2.0 */

#include <pthread.h>
#include <stdatomic.h>

#include "internal.h"

static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int initialized = 0;

PQH_STATUS PQH_init(void) {
    PQH_STATUS ret = PQH_SUCCESS;

    if (pthread_mutex_lock(&init_lock) != 0) {
        return PQH_ERROR;
    }
    if (!atomic_load(&initialized)) {
        /* Backend initialisation is added here with the first backend. */
        atomic_store(&initialized, 1);
    }
    pthread_mutex_unlock(&init_lock);
    return ret;
}

void PQH_destroy(void) {
    if (pthread_mutex_lock(&init_lock) != 0) {
        return;
    }
    if (atomic_load(&initialized)) {
        /* Backend cleanup is added here with the first backend. */
        atomic_store(&initialized, 0);
    }
    pthread_mutex_unlock(&init_lock);
}

int pqh_is_initialized(void) {
    return atomic_load(&initialized);
}

const char *PQH_version(void) {
    return PQH_VERSION_TEXT;
}
