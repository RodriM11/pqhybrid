/* SPDX-License-Identifier: Apache-2.0 */

/* pqhybrid's own random bytes (docs/DESIGN.md, section 10). Internal; not installed. */

#ifndef PQH_RAND_H
#define PQH_RAND_H

#include "../internal.h"

/* Fills buf with len random bytes from the source selected at build time (PQH_RAND_SOURCE).
 * Returns PQH_ERROR if the source fails; buf is then cleansed. */
PQH_INTERNAL PQH_STATUS pqh_randombytes(uint8_t *buf, size_t len);

/* Test-only: routes pqh_randombytes() to fn, or back to the build-time source if fn is NULL.
 * Not thread-safe; reachable only by test binaries linking the internal object library. */
PQH_INTERNAL void pqh_rand_set_test_override(PQH_STATUS (*fn)(uint8_t *buf, size_t len));

/* Source implementations. */
PQH_INTERNAL PQH_STATUS pqh_randombytes_system(uint8_t *buf, size_t len);

#endif /* PQH_RAND_H */
