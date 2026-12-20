/* SPDX-License-Identifier: Apache-2.0 */

/**
 * @file log.h
 * @brief Optional diagnostic logging through an application callback.
 *
 * Logging is compiled in only when the library is built with -DPQH_LOGGING=ON, which defines
 * PQH_LOGGING in pqhybrid_config.h. Otherwise these functions exist but return
 * PQH_ERR_UNSUPPORTED and the library produces no records.
 *
 * The library never writes to stdout or stderr itself: records go only to the callback set with
 * PQH_set_log_callback(). Records never contain key material, shared secrets, seeds, random
 * bytes, messages, contexts or signatures (docs/DESIGN.md, section 13.1).
 */

#ifndef PQHYBRID_LOG_H
#define PQHYBRID_LOG_H

#include <pqhybrid/common.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Severity of a log record; a record is delivered when its level is <= the configured level. */
typedef enum {
    PQH_LOG_NONE = 0,  /**< Level setting only: deliver nothing */
    PQH_LOG_ERROR = 1, /**< An operation failed (backend error, randomness failure, ...) */
    PQH_LOG_WARN = 2,  /**< The caller misused the API (invalid argument, not initialised, ...) */
    PQH_LOG_INFO = 3,  /**< Library lifecycle (initialisation, cleanup) */
    PQH_LOG_DEBUG = 4, /**< Detail useful when diagnosing a problem */
} PQH_LOG_LEVEL;

/** Maximum length of PQH_LOG_RECORD.message, terminating NUL included; longer text is cut. */
#define PQH_LOG_MESSAGE_MAX 256

/** A log record. All pointers are valid only for the duration of the callback. */
typedef struct {
    PQH_LOG_LEVEL level;
    const char *component; /**< Part of the library, e.g. "init", "kem", "sig", "rand" */
    const char *function;  /**< Function that produced the record */
    const char *message;   /**< NUL-terminated text, at most PQH_LOG_MESSAGE_MAX bytes */
} PQH_LOG_RECORD;

/**
 * Callback receiving log records. It may be called from any thread that uses the library, and
 * concurrently, so it must be thread-safe. It must not call pqhybrid functions other than
 * PQH_log_level_string().
 */
typedef void (*PQH_LOG_CALLBACK)(const PQH_LOG_RECORD *record, void *user);

/**
 * Sets the callback receiving log records. May be called before PQH_init(). Set it once, before
 * other threads use the library: after a change, calls to the previous callback already under way
 * in other threads may still complete.
 *
 * @param callback function receiving each record; NULL stops logging
 * @param user pointer passed unchanged to the callback (ignored when callback is NULL)
 * @return PQH_SUCCESS, or PQH_ERR_UNSUPPORTED if the library was built without PQH_LOGGING.
 */
PQH_API PQH_STATUS PQH_set_log_callback(PQH_LOG_CALLBACK callback, void *user);

/**
 * Sets the most verbose level delivered to the callback. May be called before PQH_init().
 *
 * @param level PQH_LOG_NONE (nothing) to PQH_LOG_DEBUG (everything); the default is PQH_LOG_WARN
 * @return PQH_SUCCESS, PQH_ERR_INVALID_ARG for an unknown level, or PQH_ERR_UNSUPPORTED if the
 *         library was built without PQH_LOGGING.
 */
PQH_API PQH_STATUS PQH_set_log_level(PQH_LOG_LEVEL level);

/**
 * Name of a log level.
 *
 * @param level any value
 * @return "NONE", "ERROR", "WARN", "INFO" or "DEBUG", or "UNKNOWN" (static strings).
 */
PQH_API const char *PQH_log_level_string(PQH_LOG_LEVEL level);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_LOG_H */
