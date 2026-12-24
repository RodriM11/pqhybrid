/* SPDX-License-Identifier: Apache-2.0 */

/* rfc9954 run directly, on a list of components that no shipped algorithm has: four components
 * (X25519, ECDH P-256, ML-KEM-768 and ML-KEM-1024; two classical, two PQ), to show that the
 * construction takes any number of components in any order. Checks that the sizes are the sums
 * of the components', a round trip, that the shared secret is the components' secrets
 * concatenated in that order (each decapsulated here from its part of the ciphertext with its
 * part of the secret key), and that a changed byte in each component's ciphertext changes the
 * shared secret. A build that lacks one of the components skips the test (exit code 77). Built
 * only when an algorithm of the construction is in the build, since the construction's code is
 * compiled only then; test_kem_algs checks the shipped algorithms. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "kem/rfc9954/rfc9954.h"

#define N 4

static uint8_t pk[16384], sk[16384], ct[16384], ss[512], ss2[512], part[128];

/**
 * Runs the checks on four components.
 *
 * @return 1 if the test ran, 0 if a component is unavailable in this build.
 */
static int test_four_components(void) {
    static const PQH_KEM_COMP_ID comps[N] = {PQH_COMP_X25519, PQH_COMP_ECDH_P256,
                                             PQH_COMP_ML_KEM_768, PQH_COMP_ML_KEM_1024};
    const PQH_RFC9954_PARAMS p = {N, comps};
    size_t pk_len = 0, sk_len = 0, ct_len = 0, ss_len = 0;
    size_t o_sk = 0, o_ct = 0, o_ss = 0;

    for (size_t i = 0; i < N; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comps[i]);

        if (!pqh_comp_kem_available(comps[i])) {
            printf("four components: component %zu unavailable, skipped\n", i + 1);
            return 0;
        }
        pk_len += m->pk_len;
        sk_len += m->sk_len;
        ct_len += m->ct_len;
        ss_len += m->ss_len;
    }
    CHECK(pk_len <= sizeof(pk) && sk_len <= sizeof(sk) && ct_len <= sizeof(ct) &&
          ss_len <= sizeof(ss));
    CHECK_EQ_INT(pqh_rfc9954_keypair(&p, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_rfc9954_encaps(&p, ct, ss, pk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_rfc9954_decaps(&p, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, ss_len) == 0);

    /* each component's secret, from its own parts, in order */
    for (size_t i = 0; i < N; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comps[i]);

        CHECK(m->ss_len <= sizeof(part));
        CHECK_EQ_INT(pqh_comp_kem_decaps(comps[i], part, ct + o_ct, sk + o_sk), PQH_SUCCESS);
        CHECK(memcmp(part, ss + o_ss, m->ss_len) == 0);
        o_sk += m->sk_len;
        o_ct += m->ct_len;
        o_ss += m->ss_len;
    }
    CHECK(o_sk == sk_len && o_ct == ct_len && o_ss == ss_len);

    /* a changed byte in each component's ciphertext changes the shared secret, or is rejected */
    o_ct = 0;
    for (size_t i = 0; i < N; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comps[i]);
        size_t at = o_ct + m->ct_len - 1;
        PQH_STATUS r;

        ct[at] ^= 0x01;
        r = pqh_rfc9954_decaps(&p, ss2, ct, sk);
        CHECK(r != PQH_SUCCESS || memcmp(ss, ss2, ss_len) != 0);
        ct[at] ^= 0x01;
        o_ct += m->ct_len;
    }
    printf("four components: ok\n");
    return 1;
}

/* main: see the file's header comment. */
int main(void) {
    int ran;

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    ran = test_four_components();
    PQH_destroy();
    if (!ran && pqh_test_failures == 0) {
        return 77;
    }
    return TEST_RESULT();
}
