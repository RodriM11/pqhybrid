/* SPDX-License-Identifier: Apache-2.0 */

/**
 * @file common.h
 * @brief Status codes, library initialisation and memory helpers.
 */

#ifndef PQHYBRID_COMMON_H
#define PQHYBRID_COMMON_H

#include <stddef.h>
#include <stdint.h>

#include <pqhybrid/pqhybrid_config.h>

#if defined(__GNUC__) || defined(__clang__)
#define PQH_API __attribute__((visibility("default")))
#else
#define PQH_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Status returned by every pqhybrid function that can fail. */
typedef enum {
    PQH_SUCCESS = 0,
    PQH_ERROR = -1,           /**< Operation failed */
    PQH_ERR_INVALID_ARG = -2, /**< Invalid argument (NULL pointer, out-of-range length, ...) */
    PQH_ERR_UNSUPPORTED = -3, /**< Operation not supported by this algorithm or build */
    PQH_ERR_VERIFY = -4,      /**< Signature verification failed */
    PQH_ERR_NOT_INIT = -5,    /**< PQH_init() has not been called */
} PQH_STATUS;

/**
 * Initialises the library and its backends (for OpenSSL, pqhybrid's own library context).
 * Must be called before any other function except the logging set-up functions. Idempotent and
 * thread-safe: concurrent and repeated calls initialise once.
 *
 * @return PQH_SUCCESS, or PQH_ERROR if a backend cannot be initialised (e.g. the OpenSSL loaded at
 *         run time is older than the minimum version); the library then stays uninitialised.
 */
PQH_API PQH_STATUS PQH_init(void);

/**
 * Releases the resources acquired by PQH_init(). Every object created since must be freed first.
 * Calling it when the library is not initialised does nothing.
 */
PQH_API void PQH_destroy(void);

/**
 * Version of the library.
 *
 * @return A static string, e.g. "0.1.0".
 */
PQH_API const char *PQH_version(void);

/**
 * Overwrites memory with zeros in a way the compiler does not remove.
 *
 * @param p   memory to cleanse; NULL is a no-op
 * @param len number of bytes to cleanse
 */
PQH_API void PQH_MEM_cleanse(void *p, size_t len);

/**
 * Cleanses heap memory, then frees it.
 *
 * @param p   memory obtained from malloc(); NULL is a no-op
 * @param len number of bytes to cleanse before freeing
 */
PQH_API void PQH_MEM_secure_free(void *p, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_COMMON_H */
