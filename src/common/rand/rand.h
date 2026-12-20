/* SPDX-License-Identifier: Apache-2.0 */

/* pqhybrid's own random bytes (docs/DESIGN.md, section 10). Internal; not installed. */

#ifndef PQH_RAND_H
#define PQH_RAND_H

#include "../internal.h"

/**
 * Random bytes from the source selected at build time (PQH_RAND_SOURCE), or from the test
 * override if one is set.
 *
 * @param[out] buf output; cleansed on failure
 * @param len number of bytes; 0 is valid
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG if buf is NULL and len > 0; PQH_ERROR if the source
 *         fails (including the OpenSSL source before PQH_init()).
 */
PQH_INTERNAL PQH_STATUS pqh_randombytes(uint8_t *buf, size_t len);

/**
 * Test-only: routes pqh_randombytes() to another source. Not thread-safe; reachable only by test
 * binaries linking the internal object library.
 *
 * @param fn replacement source, or NULL to return to the build-time source
 */
PQH_INTERNAL void pqh_rand_set_test_override(PQH_STATUS (*fn)(uint8_t *buf, size_t len));

/**
 * The operating system's random source: getrandom() on Linux, getentropy() on macOS.
 *
 * @param[out] buf output
 * @param len number of bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the system source fails.
 */
PQH_INTERNAL PQH_STATUS pqh_randombytes_system(uint8_t *buf, size_t len);

/**
 * The DRBG of pqhybrid's OpenSSL library context.
 *
 * @param[out] buf output
 * @param len number of bytes
 * @return PQH_SUCCESS; PQH_ERR_NOT_INIT before PQH_init(); PQH_ERROR if the DRBG fails.
 */
PQH_INTERNAL PQH_STATUS pqh_randombytes_openssl(uint8_t *buf, size_t len);

#endif /* PQH_RAND_H */
