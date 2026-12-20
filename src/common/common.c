/* SPDX-License-Identifier: Apache-2.0 */

#include <stdatomic.h>

#include "internal.h"
#include "lock.h"
#include "log.h"

#if defined(PQH_HAVE_BACKEND_OPENSSL)
#include "backend/openssl_helpers.h"
#endif
#if defined(PQH_HAVE_BACKEND_LIBOQS)
#include "backend/liboqs_helpers.h"
#endif

/* Serialises PQH_init() and PQH_destroy(). */
static pqh_lock init_lock = PQH_LOCK_INIT;

static atomic_int initialized = 0;

PQH_STATUS PQH_init(void) {
    if (!pqh_lock_acquire(&init_lock)) {
        pqh_log_error("init", "cannot acquire the initialisation lock");
        return PQH_ERROR;
    }
    if (!atomic_load(&initialized)) {
#if defined(PQH_HAVE_BACKEND_OPENSSL)
        if (pqh_openssl_init() != PQH_SUCCESS) {
            pqh_lock_release(&init_lock);
            pqh_log_error("init", "OpenSSL backend initialisation failed");
            return PQH_ERROR;
        }
#endif
#if defined(PQH_HAVE_BACKEND_LIBOQS)
        if (pqh_liboqs_init() != PQH_SUCCESS) {
#if defined(PQH_HAVE_BACKEND_OPENSSL)
            pqh_openssl_cleanup();
#endif
            pqh_lock_release(&init_lock);
            pqh_log_error("init", "liboqs backend initialisation failed");
            return PQH_ERROR;
        }
#endif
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
        atomic_store(&initialized, 0);
#if defined(PQH_HAVE_BACKEND_OPENSSL)
        pqh_openssl_cleanup();
#endif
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
