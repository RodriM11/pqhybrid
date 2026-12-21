/* SPDX-License-Identifier: Apache-2.0 */

/* Internal declarations shared across the library. Not installed. */

#ifndef PQH_COMMON_INTERNAL_H
#define PQH_COMMON_INTERNAL_H

#include <pqhybrid/common.h>

/* Symbols with internal (hidden) visibility in the shared library. */
#if defined(__GNUC__) || defined(__clang__)
#define PQH_INTERNAL __attribute__((visibility("hidden")))
#else
#define PQH_INTERNAL
#endif

/* Marks a static function that some build configurations do not use. */
#if defined(__GNUC__) || defined(__clang__)
#define PQH_MAYBE_UNUSED __attribute__((unused))
#else
#define PQH_MAYBE_UNUSED
#endif

/**
 * Whether the library is initialised.
 *
 * @return 1 once PQH_init() has succeeded and until PQH_destroy(), 0 otherwise.
 */
PQH_INTERNAL int pqh_is_initialized(void);

#endif /* PQH_COMMON_INTERNAL_H */
