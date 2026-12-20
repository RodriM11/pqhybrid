/* SPDX-License-Identifier: Apache-2.0 */

/* pqhybrid's internal random source (docs/DESIGN.md, section 10). */

#include <string.h>

#include "../common/test.h"
#include "common/rand/rand.h"

static size_t override_calls = 0;

static PQH_STATUS fixed_source(uint8_t *buf, size_t len) {
    override_calls++;
    memset(buf, 0x42, len);
    return PQH_SUCCESS;
}

static PQH_STATUS failing_source(uint8_t *buf, size_t len) {
    memset(buf, 0x42, len); /* partial output that must be cleansed */
    return PQH_ERROR;
}

static void test_system_source(void) {
    uint8_t a[64], b[64], big[1000];

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    CHECK_EQ_INT(pqh_randombytes(a, sizeof(a)), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_randombytes(b, sizeof(b)), PQH_SUCCESS);
    /* 2^-512 chance of a false failure */
    CHECK(!pqh_all_zero(a, sizeof(a)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);

    /* more than one getentropy() chunk on macOS */
    memset(big, 0, sizeof(big));
    CHECK_EQ_INT(pqh_randombytes(big, sizeof(big)), PQH_SUCCESS);
    CHECK(!pqh_all_zero(big + 744, 256));

    CHECK_EQ_INT(pqh_randombytes(NULL, 0), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_randombytes(NULL, 16), PQH_ERR_INVALID_ARG);
}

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
    test_system_source();
    test_override();
    return TEST_RESULT();
}
