/* SPDX-License-Identifier: Apache-2.0 */

/* Deterministic test mode (docs/DESIGN.md, section 10.3): the AES-256-CTR DRBG of the NIST PQC
 * known-answer tests (the submissions' rng.c), and the routing of every random source pqhybrid
 * uses to it: pqh_randombytes(), liboqs (OQS_randombytes_custom_algorithm()) and pqhybrid's
 * OpenSSL library context (a built-in RAND provider, defined here, made its DRBG type). Test
 * binaries only: the library has no hook for it. Deterministic mode lasts from
 * pqh_test_rng_begin() to pqh_test_rng_end(). */

#ifndef PQH_TEST_RNG_H
#define PQH_TEST_RNG_H

#include <stddef.h>
#include <stdint.h>

#include <pqhybrid/pqhybrid.h>

/**
 * Instantiates the DRBG, as the NIST rng.c randombytes_init() with no personalisation string:
 * Key = 0, V = 0, then the update function with the 48-byte seed.
 *
 * @param seed 48 bytes of entropy input
 */
void pqh_test_drbg_init(const uint8_t seed[48]);

/**
 * Draws bytes from the DRBG, as the NIST rng.c randombytes(): one AES-256 block per 16 bytes of
 * counter V, then the update function with no additional input.
 *
 * @param[out] out output
 * @param len number of bytes
 * @return 1, or 0 if AES-256 fails (out is then zeroed).
 */
int pqh_test_drbg_bytes(uint8_t *out, size_t len);

/**
 * Starts deterministic mode: instantiates the DRBG with seed, routes pqh_randombytes() and liboqs
 * to it, calls PQH_init(), then makes the test RAND provider the DRBG type of the library
 * context PQH_init() has just created, before anything draws from it. Call it instead of
 * PQH_init(), pqh_test_drbg_init() to restart the stream, and pqh_test_rng_end() when the test
 * is done, whatever its outcome.
 *
 * @param seed 48 bytes of entropy input
 * @return PQH_SUCCESS; PQH_init()'s error; or PQH_ERROR if the provider could not be installed.
 *         On failure every source is back to normal and pqhybrid is not initialised.
 */
PQH_STATUS pqh_test_rng_begin(const uint8_t seed[48]);

/**
 * Ends deterministic mode: PQH_destroy() frees the library context with its test DRBGs, and
 * pqh_randombytes() and liboqs return to their normal sources: for liboqs, the source it starts
 * with, which its build decides (OpenSSL with OQS_USE_OPENSSL, else the system source), since
 * liboqs cannot report the selected one. A later PQH_init() creates a new
 * context with OpenSSL's default DRBG. Safe to call when pqh_test_rng_begin() failed.
 */
void pqh_test_rng_end(void);

#endif /* PQH_TEST_RNG_H */
