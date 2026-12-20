/* SPDX-License-Identifier: Apache-2.0 */

#include "log.h"

#if defined(PQH_LOGGING)

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>

#include "lock.h"

/* The callback and its pointer change together under config_lock. effective_level is the
 * configured level while a callback is set and PQH_LOG_NONE otherwise, so that the check made
 * before every record is a single atomic load. */
static pqh_lock config_lock = PQH_LOCK_INIT;
static PQH_LOG_CALLBACK log_callback = NULL;
static void *log_user = NULL;
static PQH_LOG_LEVEL log_level = PQH_LOG_WARN;
static atomic_int effective_level = PQH_LOG_NONE;

/* Recomputes the level checked before each record; called with config_lock held. */
static void update_effective_level(void) {
    atomic_store(&effective_level, log_callback != NULL ? (int)log_level : (int)PQH_LOG_NONE);
}

PQH_STATUS PQH_set_log_callback(PQH_LOG_CALLBACK callback, void *user) {
    if (!pqh_lock_acquire(&config_lock)) {
        return PQH_ERROR;
    }
    log_callback = callback;
    log_user = callback != NULL ? user : NULL;
    update_effective_level();
    pqh_lock_release(&config_lock);
    return PQH_SUCCESS;
}

PQH_STATUS PQH_set_log_level(PQH_LOG_LEVEL level) {
    if ((int)level < (int)PQH_LOG_NONE || (int)level > (int)PQH_LOG_DEBUG) {
        return PQH_ERR_INVALID_ARG;
    }
    if (!pqh_lock_acquire(&config_lock)) {
        return PQH_ERROR;
    }
    log_level = level;
    update_effective_level();
    pqh_lock_release(&config_lock);
    return PQH_SUCCESS;
}

int pqh_log_enabled(PQH_LOG_LEVEL level) {
    return (int)level != (int)PQH_LOG_NONE &&
           (int)level <= atomic_load_explicit(&effective_level, memory_order_relaxed);
}

void pqh_log_emit(PQH_LOG_LEVEL level, const char *component, const char *function,
                  const char *format, ...) {
    char message[PQH_LOG_MESSAGE_MAX];
    PQH_LOG_RECORD record;
    PQH_LOG_CALLBACK callback;
    void *user;
    va_list args;

    /* Copy the configuration and call the callback without the lock held, so that the callback
     * cannot deadlock the library and records from different threads are not serialised. */
    if (!pqh_lock_acquire(&config_lock)) {
        return;
    }
    callback = log_callback;
    user = log_user;
    if (callback == NULL || (int)level == (int)PQH_LOG_NONE || (int)level > (int)log_level) {
        callback = NULL;
    }
    pqh_lock_release(&config_lock);
    if (callback == NULL) {
        return;
    }

    va_start(args, format);
    if (vsnprintf(message, sizeof(message), format, args) < 0) {
        message[0] = '\0';
    }
    va_end(args);

    record.level = level;
    record.component = component != NULL ? component : "";
    record.function = function != NULL ? function : "";
    record.message = message;
    callback(&record, user);
}

#else

PQH_STATUS PQH_set_log_callback(PQH_LOG_CALLBACK callback, void *user) {
    (void)callback;
    (void)user;
    return PQH_ERR_UNSUPPORTED;
}

PQH_STATUS PQH_set_log_level(PQH_LOG_LEVEL level) {
    (void)level;
    return PQH_ERR_UNSUPPORTED;
}

#endif

const char *PQH_log_level_string(PQH_LOG_LEVEL level) {
    switch (level) {
    case PQH_LOG_NONE:
        return "NONE";
    case PQH_LOG_ERROR:
        return "ERROR";
    case PQH_LOG_WARN:
        return "WARN";
    case PQH_LOG_INFO:
        return "INFO";
    case PQH_LOG_DEBUG:
        return "DEBUG";
    }
    return "UNKNOWN";
}
