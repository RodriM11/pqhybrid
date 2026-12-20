/* SPDX-License-Identifier: Apache-2.0 */

/* Internal logging macros (docs/DESIGN.md, section 13.1). Not installed.
 *
 *   pqh_log_error(component, format, ...)
 *   pqh_log_warn(component, format, ...)
 *   pqh_log_info(component, format, ...)
 *   pqh_log_debug(component, format, ...)
 *
 * format is a printf format. Arguments must never be, or be derived from, secret data (keys,
 * shared secrets, seeds, random bytes), nor messages, contexts or signatures: only algorithm
 * names, lengths, status codes and backend error codes/strings. Records are never produced on
 * paths whose timing must not depend on secrets (e.g. implicit rejection in decapsulation).
 *
 * Without PQH_LOGGING the macros expand to code that is never executed, so the arguments are
 * still type-checked against the format but not evaluated, and no code is generated. */

#ifndef PQH_COMMON_LOG_H
#define PQH_COMMON_LOG_H

#include <pqhybrid/log.h>

#include "internal.h"

#if defined(__GNUC__) || defined(__clang__)
#define PQH_PRINTF_FORMAT(fmt_index, first_arg)                                                    \
    __attribute__((format(printf, fmt_index, first_arg)))
#else
#define PQH_PRINTF_FORMAT(fmt_index, first_arg)
#endif

#if defined(PQH_LOGGING)

/**
 * Whether a record of a level would be delivered: a callback is set and the configured level
 * includes it. Checked before formatting, so disabled records cost one atomic load.
 *
 * @param level level of the record
 * @return 1 if it would be delivered, 0 otherwise (always 0 for PQH_LOG_NONE).
 */
PQH_INTERNAL int pqh_log_enabled(PQH_LOG_LEVEL level);

/**
 * Formats a record into a stack buffer of PQH_LOG_MESSAGE_MAX bytes (longer text is cut) and
 * delivers it to the callback, if one is set and the level is enabled.
 *
 * @param level level of the record
 * @param component part of the library, e.g. "kem"; NULL becomes ""
 * @param function producing function (__func__); NULL becomes ""
 * @param format printf format; arguments must never be secret data (see above)
 * @param ... arguments of the format
 */
PQH_INTERNAL void pqh_log_emit(PQH_LOG_LEVEL level, const char *component, const char *function,
                               const char *format, ...) PQH_PRINTF_FORMAT(4, 5);

#define PQH_LOG_AT(level, component, ...)                                                          \
    do {                                                                                           \
        if (pqh_log_enabled(level)) {                                                              \
            pqh_log_emit(level, component, __func__, __VA_ARGS__);                                 \
        }                                                                                          \
    } while (0)

#else

/**
 * Never called: lets the compiler check the format and arguments of disabled logging calls.
 *
 * @param format printf format
 * @param ... arguments of the format
 */
static inline void pqh_log_format_check(const char *format, ...) PQH_PRINTF_FORMAT(1, 2);

/**
 * Definition of the format check above; does nothing.
 *
 * @param format printf format
 * @param ... arguments of the format
 */
static inline void pqh_log_format_check(const char *format, ...) {
    (void)format;
}

#define PQH_LOG_AT(level, component, ...)                                                          \
    do {                                                                                           \
        if (0) {                                                                                   \
            (void)(component);                                                                     \
            pqh_log_format_check(__VA_ARGS__);                                                     \
        }                                                                                          \
    } while (0)

#endif

#define pqh_log_error(component, ...) PQH_LOG_AT(PQH_LOG_ERROR, component, __VA_ARGS__)
#define pqh_log_warn(component, ...)  PQH_LOG_AT(PQH_LOG_WARN, component, __VA_ARGS__)
#define pqh_log_info(component, ...)  PQH_LOG_AT(PQH_LOG_INFO, component, __VA_ARGS__)
#define pqh_log_debug(component, ...) PQH_LOG_AT(PQH_LOG_DEBUG, component, __VA_ARGS__)

#endif /* PQH_COMMON_LOG_H */
