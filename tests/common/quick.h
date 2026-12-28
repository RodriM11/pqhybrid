/* SPDX-License-Identifier: Apache-2.0 */

/* Quick mode's choice of algorithms (docs/DESIGN.md, section 15.4). Under Valgrind
 * (PQH_TEST_QUICK), the tests that loop over algorithms check pqhybrid's hybrid code, not the
 * components, so they run one algorithm per configuration: the same construction, the same
 * per-algorithm choices, and components of the same kinds in the same order. Two components are
 * of the same kind when the construction code cannot tell them apart: same role, same family and
 * same capability flags. ML-KEM-768 and ML-KEM-1024 are of the same kind, and so are X25519 and
 * X448, or ECDH P-256 and P-384. */

#ifndef PQH_TEST_QUICK_H
#define PQH_TEST_QUICK_H

#include <stddef.h>

#include "common/components/components.h"

/**
 * Whether two KEM components are of the same kind for quick mode.
 *
 * @param a a component
 * @param b another component
 * @return 1 if they have the same role, family and flags, 0 otherwise (also for an unknown
 *         identifier).
 */
static inline int pqh_test_same_kem_kind(PQH_KEM_COMP_ID a, PQH_KEM_COMP_ID b) {
    const PQH_KEM_COMP_META *ma = pqh_kem_comp_meta(a), *mb = pqh_kem_comp_meta(b);

    return ma != NULL && mb != NULL && ma->role == mb->role && ma->family == mb->family &&
           ma->flags == mb->flags;
}

/**
 * Whether two sequences of KEM components are of the same kinds, in order.
 *
 * @param a components, n entries
 * @param b other components, n entries
 * @param n number of components
 * @return 1 if every pair is of the same kind, 0 otherwise.
 */
static inline int pqh_test_same_kem_kinds(const PQH_KEM_COMP_ID *a, const PQH_KEM_COMP_ID *b,
                                          size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!pqh_test_same_kem_kind(a[i], b[i])) {
            return 0;
        }
    }
    return 1;
}

#endif /* PQH_TEST_QUICK_H */
