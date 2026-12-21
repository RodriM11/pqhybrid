/* SPDX-License-Identifier: Apache-2.0 */

#include "liboqs_helpers.h"

#include <stdlib.h>

#include "../log.h"

#if !defined(PQH_LIBOQS_MIN_VERSION_NUMBER) || !defined(PQH_LIBOQS_MIN_VERSION_TEXT)
#error "PQH_LIBOQS_MIN_VERSION_NUMBER/TEXT not defined: build with CMake"
#endif

/**
 * Version number of a liboqs version string, as major * 10000 + minor * 100 + patch.
 *
 * @param text version string, e.g. "0.17.0" or "0.17.0-dev"
 * @return The number, or -1 if text does not start with three dot-separated numbers.
 */
static long version_number(const char *text) {
    long parts[3];
    char *end;

    for (int i = 0; i < 3; i++) {
        parts[i] = strtol(text, &end, 10);
        if (end == text || parts[i] < 0 || parts[i] > 99 || (i < 2 && *end != '.')) {
            return -1;
        }
        text = end + 1;
    }
    return parts[0] * 10000 + parts[1] * 100 + parts[2];
}

/* Checks the loaded liboqs and initialises it (header). */
PQH_STATUS pqh_liboqs_init(void) {
    const char *loaded = OQS_version();

    if (version_number(loaded) < PQH_LIBOQS_MIN_VERSION_NUMBER) {
        pqh_log_error("backend/liboqs", "liboqs %s loaded; %s or later is required", loaded,
                      PQH_LIBOQS_MIN_VERSION_TEXT);
        return PQH_ERROR;
    }
    OQS_init();
    pqh_log_info("backend/liboqs", "liboqs %s", loaded);
    return PQH_SUCCESS;
}

/* Logs a failed liboqs call (header). */
PQH_STATUS pqh_liboqs_fail(PQH_LOG_LEVEL level, const char *function, const char *alg,
                           const char *what, OQS_STATUS status) {
#if defined(PQH_LOGGING)
    if (pqh_log_enabled(level)) {
        pqh_log_emit(level, "backend/liboqs", function, "%s: %s %s (OQS_STATUS %d)", alg, what,
                     level == PQH_LOG_ERROR ? "failed" : "rejected the input", (int)status);
    }
#else
    (void)level;
    (void)function;
    (void)alg;
    (void)what;
    (void)status;
#endif
    return PQH_ERROR;
}
