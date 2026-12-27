/* SPDX-License-Identifier: Apache-2.0 */

/* The deterministic test mode (tests/common/test_rng.h, docs/DESIGN.md, section 10.3), which the
 * known-answer tests run in:
 *
 *   - the DRBG gives the first seed of every NIST PQC .rsp file from the NIST generator's entropy
 *     input (randombytes_init(0..47));
 *   - pqh_randombytes(), pqhybrid's OpenSSL library context and liboqs each give the DRBG's next
 *     bytes;
 *   - a recording copies exactly what the sources took; a replay serves recorded bytes in order,
 *     and reports an operation that took fewer, or asked for more;
 *   - after pqh_test_rng_end(), a new PQH_init() has none of the sources on the DRBG's stream,
 *     and a second deterministic run starts from its seed again. */

#include <stdio.h>
#include <string.h>

#include <openssl/rand.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "../common/test_rng.h"
#include "common/backend/openssl_helpers.h"
#include "common/rand/rand.h"
#if defined(PQH_HAVE_BACKEND_LIBOQS)
#include <oqs/oqs.h>
#endif

/**
 * The DRBG's self-test, and the routing of each random source to it.
 */
static void check_rng(void) {
    static const char nist_seed[] = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abc"
                                    "fde7056a8c266f9ef97ed08541dbd2e1ffa1";
    uint8_t entropy[48], expect[48], got[48];

    for (size_t i = 0; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)i;
    }
    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(got, sizeof(got)));
    pqh_test_unhex(expect, sizeof(expect), nist_seed);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);

    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(expect, sizeof(expect)));
    pqh_test_drbg_init(entropy);
    CHECK_EQ_INT(pqh_randombytes(got, sizeof(got)), PQH_SUCCESS);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    pqh_test_drbg_init(entropy);
    OQS_randombytes(got, sizeof(got));
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
#endif
}

/**
 * Recording and replay, through every source.
 */
static void check_record_replay(void) {
    uint8_t entropy[48] = {1}, record[64], got[64], small[8];
    size_t used = 0;

    /* a recording takes what every source drew, in order */
    pqh_test_drbg_init(entropy);
    pqh_test_rng_record(record, sizeof(record));
    CHECK_EQ_INT(pqh_randombytes(got, 16), PQH_SUCCESS);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got + 16, 16, 0) == 1);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    OQS_randombytes(got + 32, 16);
    CHECK(pqh_test_rng_record_end() == 48);
    CHECK(memcmp(record, got, 48) == 0);
#else
    CHECK(pqh_test_rng_record_end() == 32);
    CHECK(memcmp(record, got, 32) == 0);
#endif
    /* a recording too small for what was drawn is reported */
    pqh_test_rng_record(small, sizeof(small));
    CHECK_EQ_INT(pqh_randombytes(got, 16), PQH_SUCCESS);
    CHECK(pqh_test_rng_record_end() == (size_t)-1);

    /* a replay serves the bytes in order, whichever source asks */
    pqh_test_rng_replay(record, 32);
    CHECK_EQ_INT(pqh_randombytes(got, 8), PQH_SUCCESS);
    CHECK(RAND_bytes_ex(pqh_openssl_libctx(), got + 8, 24, 0) == 1);
    CHECK(pqh_test_rng_replay_end(&used) == 1 && used == 32);
    CHECK(memcmp(got, record, 32) == 0);
    /* taking fewer bytes, or asking for more, is reported */
    pqh_test_rng_replay(record, 32);
    CHECK_EQ_INT(pqh_randombytes(got, 16), PQH_SUCCESS);
    CHECK(pqh_test_rng_replay_end(&used) == 0 && used == 16);
    pqh_test_rng_replay(record, 8);
    CHECK_EQ_INT(pqh_randombytes(got, 16), PQH_ERROR);
    CHECK(pqh_test_rng_replay_end(&used) == 0 && used == 0);
    /* after the replay, the DRBG again */
    pqh_test_drbg_init(entropy);
    CHECK_EQ_INT(pqh_randombytes(got, 16), PQH_SUCCESS);
    CHECK(memcmp(got, record, 16) == 0);
}

/**
 * After pqh_test_rng_end(): a new PQH_init() has none of the sources on the DRBG's stream, and a
 * second deterministic run starts from its seed again.
 */
static void check_lifted(void) {
    uint8_t entropy[48] = {0}, stream[48], got[48];

    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(stream, sizeof(stream)));
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    pqh_test_drbg_init(entropy);
    CHECK_EQ_INT(pqh_randombytes(got, sizeof(got)), PQH_SUCCESS);
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    pqh_test_drbg_init(entropy);
    OQS_randombytes(got, sizeof(got));
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
#endif
    PQH_destroy();

    CHECK_EQ_INT(pqh_test_rng_begin(entropy), PQH_SUCCESS);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, stream, sizeof(got)) == 0);
    pqh_test_rng_end();
}

int main(void) {
    static const uint8_t zero[48] = {0};

    if (pqh_test_rng_begin(zero) != PQH_SUCCESS) {
        fprintf(stderr, "deterministic mode could not start\n");
        return 1;
    }
    check_rng();
    check_record_replay();
    pqh_test_rng_end();
    check_lifted();
    return TEST_RESULT();
}
