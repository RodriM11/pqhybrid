/* SPDX-License-Identifier: Apache-2.0 */

/* composite_nested_rfc9955 run directly, on a list of components that no shipped algorithm
 * has: four components (ECDSA P-256, ECDSA P-384, Ed25519 and ML-DSA-65; three classical, one
 * PQ), to show that the construction takes any number of components in any order. Checks a
 * round trip with a context, that the length fields delimit every component signature and end at
 * the end of the signature, that a changed byte in each component signature is rejected, and that
 * the first component signature taken from another signature of the same message under the same
 * key pair is rejected, since the later components signed the original (strong nesting). A
 * build that lacks one of the components skips the test (exit code 77). Built only when an
 * algorithm of the construction is in the build, since the construction's code is compiled only
 * then; test_sig_algs checks the shipped algorithms. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_sig/component_sig.h"
#include "sig/composite_nested_rfc9955/composite_nested_rfc9955.h"

#define MLEN 64

static uint8_t pk[8192], sk[8192], sig[16384], sig2[16384], sig3[16384], msg[MLEN], ctx[16];

/**
 * Runs the checks on four components.
 *
 * @return 1 if the test ran, 0 if a component is unavailable in this build.
 */
static int test_four_components(void) {
    static const PQH_SIG_COMP_ID comps[] = {PQH_COMP_ECDSA_P256_SHA256, PQH_COMP_ECDSA_P384_SHA384,
                                            PQH_COMP_ED25519, PQH_COMP_ML_DSA_65};
    static const uint8_t label[] = "PQHSIG-TEST-FOUR";
    const PQH_COMPOSITE_NESTED_RFC9955_PARAMS p = {4, comps, label, sizeof(label) - 1,
                                                   PQH_HASH_SHA512};
    size_t len = 0, at = 0, max = 0;

    for (size_t i = 0; i < 4; i++) {
        if (!pqh_comp_sig_available(comps[i])) {
            printf("four components: component %zu unavailable, skipped\n", i + 1);
            return 0;
        }
        max += PQH_SIG_COMPOSITE_LEN_BYTES + pqh_sig_comp_meta(comps[i])->sig_max_len;
    }
    for (size_t i = 0; i < MLEN; i++) {
        msg[i] = (uint8_t)i;
    }
    memset(ctx, 0x5a, sizeof(ctx));
    CHECK(max <= sizeof(sig));
    CHECK_EQ_INT(pqh_composite_nested_rfc9955_keypair(&p, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_composite_nested_rfc9955_sign(&p, sig, &len, msg, MLEN, ctx, sizeof(ctx), sk),
                 PQH_SUCCESS);
    CHECK(len > 0 && len <= max);
    CHECK_EQ_INT(pqh_composite_nested_rfc9955_verify(&p, msg, MLEN, sig, len, ctx, sizeof(ctx), pk),
                 PQH_SUCCESS);
    CHECK_EQ_INT(pqh_composite_nested_rfc9955_verify(&p, msg, MLEN, sig, len, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_sig_composite_check(comps, 4, sig, len), PQH_SUCCESS);
    for (size_t i = 0; i < 4; i++) {
        const uint8_t *part;
        size_t part_len, mid;

        pqh_sig_composite_next(sig, &at, &part, &part_len);
        CHECK(part_len >= pqh_sig_comp_meta(comps[i])->sig_min_len &&
              part_len <= pqh_sig_comp_meta(comps[i])->sig_max_len);
        mid = (size_t)(part - sig) + part_len / 2;
        sig[mid] ^= 0x01;
        CHECK_EQ_INT(
            pqh_composite_nested_rfc9955_verify(&p, msg, MLEN, sig, len, ctx, sizeof(ctx), pk),
            PQH_ERR_VERIFY);
        sig[mid] ^= 0x01;
    }
    CHECK(at == len);

    /* nested: the first component signature from another signature under the same key pair */
    {
        size_t len2 = 0, at2 = 0, first_len, first_len2;
        const uint8_t *first, *first2;

        CHECK_EQ_INT(
            pqh_composite_nested_rfc9955_sign(&p, sig2, &len2, msg, MLEN, ctx, sizeof(ctx), sk),
            PQH_SUCCESS);
        at = 0;
        pqh_sig_composite_next(sig, &at, &first, &first_len);
        pqh_sig_composite_next(sig2, &at2, &first2, &first_len2);
        CHECK(first_len2 != first_len || memcmp(first, first2, first_len) != 0); /* ECDSA */
        memcpy(sig3, sig2, at2);                /* len_1 || sig_1 of the other signature */
        memcpy(sig3 + at2, sig + at, len - at); /* the rest of this one */
        CHECK_EQ_INT(pqh_composite_nested_rfc9955_verify(&p, msg, MLEN, sig3, at2 + len - at, ctx,
                                                         sizeof(ctx), pk),
                     PQH_ERR_VERIFY);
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
