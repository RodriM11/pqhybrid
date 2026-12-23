/* SPDX-License-Identifier: Apache-2.0 */

/* Minimal test helpers: each test binary returns non-zero if any check failed. */

#ifndef PQH_TEST_H
#define PQH_TEST_H

#include <stdio.h>
#include <stdlib.h>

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

/**
 * Whether the tests run in quick mode: the environment variable PQH_TEST_QUICK is set (the
 * Valgrind workflow sets it).
 *
 * @return 1 in quick mode, 0 otherwise.
 */
static inline int pqh_test_quick(void) {
    return getenv("PQH_TEST_QUICK") != NULL;
}

/**
 * Whether a string starts with a prefix.
 *
 * @param s the string
 * @param prefix the prefix
 * @return 1 if s starts with prefix, 0 otherwise.
 */
static inline int pqh_test_starts_with(const char *s, const char *prefix) {
    while (*prefix != '\0') {
        if (*s++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

/**
 * Whether a test should leave out a slow component: with the environment variable PQH_TEST_QUICK
 * set (the Valgrind workflow sets it), the components whose single operations take up to seconds
 * natively. They are the SLH-DSA small ("s") parameter sets, whose code paths are those of the
 * fast ("f") sets, which still run, and the round 3 signatures FAEST, SQIsign, MQOM and SDitH,
 * whose verification vectors still run.
 *
 * @param name component name, e.g. "SLH-DSA-SHA2-128s"
 * @return 1 to leave the component out, 0 otherwise.
 */
static inline int pqh_test_skip_slow(const char *name) {
    static const char *const slow_prefixes[] = {"FAEST", "SQIsign", "mqom", "SDitH"};
    size_t len = 0;

    if (!pqh_test_quick()) {
        return 0;
    }
    while (name[len] != '\0') {
        len++;
    }
    if (len > 8 && pqh_test_starts_with(name, "SLH") && name[len - 1] == 's') {
        return 1;
    }
    for (size_t i = 0; i < sizeof(slow_prefixes) / sizeof(slow_prefixes[0]); i++) {
        if (pqh_test_starts_with(name, slow_prefixes[i])) {
            return 1;
        }
    }
    return 0;
}

#define TEST_RESULT()                                                                              \
    (pqh_test_failures == 0 ? (printf("all checks passed\n"), 0)                                   \
                            : (fprintf(stderr, "%d check(s) failed\n", pqh_test_failures), 1))

#endif /* PQH_TEST_H */
