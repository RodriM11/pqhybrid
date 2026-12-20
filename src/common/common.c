/* SPDX-License-Identifier: Apache-2.0 */

#include <stdatomic.h>

#include "internal.h"
#include "lock.h"
#include "log.h"

/* Serialises PQH_init() and PQH_destroy(). */
static pqh_lock init_lock = PQH_LOCK_INIT;

static atomic_int initialized = 0;

PQH_STATUS PQH_init(void) {
    if (!pqh_lock_acquire(&init_lock)) {
        pqh_log_error("init", "cannot acquire the initialisation lock");
        return PQH_ERROR;
    }
    if (!atomic_load(&initialized)) {
        /* Backend initialisation is added here with the first backend. */
        atomic_store(&initialized, 1);
        pqh_log_info("init", "pqhybrid %s initialised", PQH_VERSION_TEXT);
    }
    pqh_lock_release(&init_lock);
    return PQH_SUCCESS;
}

void PQH_destroy(void) {
    if (!pqh_lock_acquire(&init_lock)) {
        pqh_log_error("init", "cannot acquire the initialisation lock");
        return;
    }
    if (atomic_load(&initialized)) {
        /* Backend cleanup is added here with the first backend. */
        atomic_store(&initialized, 0);
        pqh_log_info("init", "pqhybrid destroyed");
    }
    pqh_lock_release(&init_lock);
}

int pqh_is_initialized(void) {
    return atomic_load(&initialized);
}

const char *PQH_version(void) {
    return PQH_VERSION_TEXT;
}
