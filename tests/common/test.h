/* SPDX-License-Identifier: Apache-2.0 */

/* Minimal test helpers: each test binary returns non-zero if any check failed. */

#ifndef PQH_TEST_H
#define PQH_TEST_H

#include <stdio.h>

static int pqh_test_failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);               \
            pqh_test_failures++;                                                                   \
        }                                                                                          \
    } while (0)

#define CHECK_EQ_INT(a, b)                                                                         \
    do {                                                                                           \
        long long pqh_a_ = (long long)(a), pqh_b_ = (long long)(b);                                \
        if (pqh_a_ != pqh_b_) {                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s == %s (%lld != %lld)\n", __FILE__, __LINE__,  \
                    #a, #b, pqh_a_, pqh_b_);                                                       \
            pqh_test_failures++;                                                                   \
        }                                                                                          \
    } while (0)

/**
 * Whether a buffer holds only zeros.
 *
 * @param p the buffer
 * @param len its length
 * @return 1 if all len bytes are zero, 0 otherwise.
 */
static inline int pqh_all_zero(const unsigned char *p, size_t len) {
    unsigned char acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

#define TEST_RESULT()                                                                              \
    (pqh_test_failures == 0 ? (printf("all checks passed\n"), 0)                                   \
                            : (fprintf(stderr, "%d check(s) failed\n", pqh_test_failures), 1))

#endif /* PQH_TEST_H */
