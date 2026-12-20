/* SPDX-License-Identifier: Apache-2.0 */

/* pqhybrid's internal random source (docs/DESIGN.md, section 10). */

#include <string.h>

#include "../common/test.h"
#include "common/rand/rand.h"

static size_t override_calls = 0;

/**
 * Test override writing a known pattern and counting its calls.
 *
 * @param[out] buf output
 * @param len its length
 * @return PQH_SUCCESS.
 */
static PQH_STATUS fixed_source(uint8_t *buf, size_t len) {
    override_calls++;
    memset(buf, 0x42, len);
    return PQH_SUCCESS;
}

/**
 * Test override writing a pattern, as partial output, and failing.
 *
 * @param[out] buf output
 * @param len its length
 * @return PQH_ERROR.
 */
static PQH_STATUS failing_source(uint8_t *buf, size_t len) {
    memset(buf, 0x42, len); /* partial output that must be cleansed */
    return PQH_ERROR;
}

/**
 * Checks a random source: two draws differ and are not zero, and a 1000-byte draw spans several
 * getentropy() chunks on macOS. A false failure has probability 2^-512.
 *
 * @param source the source to check
 */
static void check_source(PQH_STATUS (*source)(uint8_t *, size_t)) {
    uint8_t a[64], b[64], big[1000];

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    CHECK_EQ_INT(source(a, sizeof(a)), PQH_SUCCESS);
    CHECK_EQ_INT(source(b, sizeof(b)), PQH_SUCCESS);
    CHECK(!pqh_all_zero(a, sizeof(a)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    memset(big, 0, sizeof(big));
    CHECK_EQ_INT(source(big, sizeof(big)), PQH_SUCCESS);
    CHECK(!pqh_all_zero(big + 744, 256));
}

/* The configured source and each source directly. */
static void test_sources(void) {
    /* the configured source, through pqh_randombytes() */
    check_source(pqh_randombytes);
    CHECK_EQ_INT(pqh_randombytes(NULL, 0), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_randombytes(NULL, 16), PQH_ERR_INVALID_ARG);

    /* each source directly */
    check_source(pqh_randombytes_system);
#if defined(PQH_HAVE_BACKEND_OPENSSL) && defined(PQH_RAND_SOURCE_OPENSSL)
    check_source(pqh_randombytes_openssl);
#endif
}

/* The OpenSSL source fails, with a cleansed buffer, before PQH_init(). */
static void test_requires_init(void) {
#if defined(PQH_RAND_SOURCE_OPENSSL)
    uint8_t buf[16];

    memset(buf, 0x42, sizeof(buf));
    CHECK_EQ_INT(pqh_randombytes(buf, sizeof(buf)), PQH_ERROR);
    CHECK(pqh_all_zero(buf, sizeof(buf)));
#endif
}

/* The test override replaces the source and its failures cleanse the buffer. */
static void test_override(void) {
    uint8_t buf[32];

    pqh_rand_set_test_override(fixed_source);
    CHECK_EQ_INT(pqh_randombytes(buf, sizeof(buf)), PQH_SUCCESS);
    CHECK_EQ_INT(override_calls, 1);
    CHECK(buf[0] == 0x42 && buf[31] == 0x42);

    pqh_rand_set_test_override(failing_source);
    CHECK_EQ_INT(pqh_randombytes(buf, sizeof(buf)), PQH_ERROR);
    CHECK(pqh_all_zero(buf, sizeof(buf)));

    pqh_rand_set_test_override(NULL);
    CHECK_EQ_INT(pqh_randombytes(buf, sizeof(buf)), PQH_SUCCESS);
    CHECK_EQ_INT(override_calls, 1);
}

int main(void) {
    test_requires_init();
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_sources();
    test_override();
    PQH_destroy();
    return TEST_RESULT();
}
