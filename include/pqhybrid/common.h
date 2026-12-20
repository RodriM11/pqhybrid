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
 * Initialises the library and its backends. Must be called before any other function.
 * Idempotent and thread-safe.
 */
PQH_API PQH_STATUS PQH_init(void);

/** Releases the resources acquired by PQH_init(). Objects created before must be freed first. */
PQH_API void PQH_destroy(void);

/** Version of the library, e.g. "0.1.0". */
PQH_API const char *PQH_version(void);

/** Overwrites len bytes at p with zeros; not removed by compiler optimisation. NULL p is a no-op.
 */
PQH_API void PQH_MEM_cleanse(void *p, size_t len);

/** Cleanses len bytes at p, then frees p. NULL p is a no-op. */
PQH_API void PQH_MEM_secure_free(void *p, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_COMMON_H */
