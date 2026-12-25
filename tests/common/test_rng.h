/* SPDX-License-Identifier: Apache-2.0 */

/* Deterministic test mode (docs/DESIGN.md, section 10.3): the AES-256-CTR DRBG of the NIST PQC
 * known-answer tests (the submissions' rng.c), and the routing of every random source pqhybrid
 * uses to it: pqh_randombytes(), liboqs (OQS_randombytes_custom_algorithm()) and pqhybrid's
 * OpenSSL library context (a built-in RAND provider made its DRBG type). Test binaries only. */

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
 * Initialises pqhybrid in deterministic mode: instantiates the DRBG with seed, routes
 * pqh_randombytes(), liboqs and pqhybrid's OpenSSL library context to it, then calls PQH_init().
 * Call it instead of PQH_init(), and pqh_test_drbg_init() again to restart the stream. After
 * PQH_destroy(), pqh_test_rng_release() returns every source to normal.
 *
 * @param seed 48 bytes of entropy input
 * @return PQH_init()'s status.
 */
PQH_STATUS pqh_init_with_test_rng(const uint8_t seed[48]);

/**
 * Returns pqh_randombytes(), liboqs and the next OpenSSL initialisation to their normal sources.
 * Call it after PQH_destroy().
 */
void pqh_test_rng_release(void);

#endif /* PQH_TEST_RNG_H */
