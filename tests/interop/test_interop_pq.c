/* SPDX-License-Identifier: Apache-2.0 */

/* Interoperability of the two PQ backends (docs/DESIGN.md, section 15.4). Built with
 * PQH_TEST_INTEROP, the library compiles the PQ implementations of liboqs and of OpenSSL; this
 * test calls both directly, outside the dispatch tables:
 *
 *   ML-KEM  the same seed gives the same keys; a ciphertext made by one backend decapsulates
 *           with the other to the same shared secret, also for implicit rejection
 *   ML-DSA, SLH-DSA
 *           a signature made by one backend verifies with the other, with and without a
 *           context string, and a wrong context fails with both
 *
 * With PQH_TEST_QUICK set, slow components are left out (pqh_test_skip_slow()).
 *
 * Without both backends the test is skipped (exit 77); components the installed liboqs does not
 * enable are left out. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"

#if defined(PQH_INTEROP_PQ) && defined(PQH_BUILD_PQ_LIBOQS) && defined(PQH_BUILD_PQ_OPENSSL)

#include "../common/test.h"

#include <oqs/oqsconfig.h>

#define MAX_LEN 65536

/* One component in both backends. */
/* One component in both backends; only the components the installed liboqs enables. */
typedef struct {
    int id; /* PQH_KEM_COMP_ID or PQH_SIG_COMP_ID */
    const void *liboqs;
    const void *openssl;
} PAIR;

#if defined(OQS_ENABLE_KEM_ml_kem_512)
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_ml_kem_512, pqh_pq_openssl_ml_kem_512;
#endif
#if defined(OQS_ENABLE_KEM_ml_kem_768)
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_ml_kem_768, pqh_pq_openssl_ml_kem_768;
#endif
#if defined(OQS_ENABLE_KEM_ml_kem_1024)
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_ml_kem_1024, pqh_pq_openssl_ml_kem_1024;
#endif
#if defined(OQS_ENABLE_SIG_ml_dsa_44)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_ml_dsa_44, pqh_pq_openssl_ml_dsa_44;
#endif
#if defined(OQS_ENABLE_SIG_ml_dsa_65)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_ml_dsa_65, pqh_pq_openssl_ml_dsa_65;
#endif
#if defined(OQS_ENABLE_SIG_ml_dsa_87)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_ml_dsa_87, pqh_pq_openssl_ml_dsa_87;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_128s,
    pqh_pq_openssl_slh_dsa_sha2_128s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_128f,
    pqh_pq_openssl_slh_dsa_sha2_128f;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_192s,
    pqh_pq_openssl_slh_dsa_sha2_192s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_192f,
    pqh_pq_openssl_slh_dsa_sha2_192f;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_256s,
    pqh_pq_openssl_slh_dsa_sha2_256s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_256f,
    pqh_pq_openssl_slh_dsa_sha2_256f;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_128s,
    pqh_pq_openssl_slh_dsa_shake_128s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_128f,
    pqh_pq_openssl_slh_dsa_shake_128f;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_192s,
    pqh_pq_openssl_slh_dsa_shake_192s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_192f,
    pqh_pq_openssl_slh_dsa_shake_192f;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256s)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_256s,
    pqh_pq_openssl_slh_dsa_shake_256s;
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256f)
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_shake_256f,
    pqh_pq_openssl_slh_dsa_shake_256f;
#endif

static const PAIR kems[] = {
#if defined(OQS_ENABLE_KEM_ml_kem_512)
    {PQH_COMP_ML_KEM_512, &pqh_pq_liboqs_ml_kem_512, &pqh_pq_openssl_ml_kem_512},
#endif
#if defined(OQS_ENABLE_KEM_ml_kem_768)
    {PQH_COMP_ML_KEM_768, &pqh_pq_liboqs_ml_kem_768, &pqh_pq_openssl_ml_kem_768},
#endif
#if defined(OQS_ENABLE_KEM_ml_kem_1024)
    {PQH_COMP_ML_KEM_1024, &pqh_pq_liboqs_ml_kem_1024, &pqh_pq_openssl_ml_kem_1024},
#endif
    {PQH_KEM_COMP__COUNT, NULL, NULL}, /* end */
};
static const PAIR sigs[] = {
#if defined(OQS_ENABLE_SIG_ml_dsa_44)
    {PQH_COMP_ML_DSA_44, &pqh_pq_liboqs_ml_dsa_44, &pqh_pq_openssl_ml_dsa_44},
#endif
#if defined(OQS_ENABLE_SIG_ml_dsa_65)
    {PQH_COMP_ML_DSA_65, &pqh_pq_liboqs_ml_dsa_65, &pqh_pq_openssl_ml_dsa_65},
#endif
#if defined(OQS_ENABLE_SIG_ml_dsa_87)
    {PQH_COMP_ML_DSA_87, &pqh_pq_liboqs_ml_dsa_87, &pqh_pq_openssl_ml_dsa_87},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s)
    {PQH_COMP_SLH_DSA_SHA2_128S, &pqh_pq_liboqs_slh_dsa_sha2_128s,
     &pqh_pq_openssl_slh_dsa_sha2_128s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f)
    {PQH_COMP_SLH_DSA_SHA2_128F, &pqh_pq_liboqs_slh_dsa_sha2_128f,
     &pqh_pq_openssl_slh_dsa_sha2_128f},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s)
    {PQH_COMP_SLH_DSA_SHA2_192S, &pqh_pq_liboqs_slh_dsa_sha2_192s,
     &pqh_pq_openssl_slh_dsa_sha2_192s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f)
    {PQH_COMP_SLH_DSA_SHA2_192F, &pqh_pq_liboqs_slh_dsa_sha2_192f,
     &pqh_pq_openssl_slh_dsa_sha2_192f},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s)
    {PQH_COMP_SLH_DSA_SHA2_256S, &pqh_pq_liboqs_slh_dsa_sha2_256s,
     &pqh_pq_openssl_slh_dsa_sha2_256s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f)
    {PQH_COMP_SLH_DSA_SHA2_256F, &pqh_pq_liboqs_slh_dsa_sha2_256f,
     &pqh_pq_openssl_slh_dsa_sha2_256f},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128s)
    {PQH_COMP_SLH_DSA_SHAKE_128S, &pqh_pq_liboqs_slh_dsa_shake_128s,
     &pqh_pq_openssl_slh_dsa_shake_128s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128f)
    {PQH_COMP_SLH_DSA_SHAKE_128F, &pqh_pq_liboqs_slh_dsa_shake_128f,
     &pqh_pq_openssl_slh_dsa_shake_128f},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192s)
    {PQH_COMP_SLH_DSA_SHAKE_192S, &pqh_pq_liboqs_slh_dsa_shake_192s,
     &pqh_pq_openssl_slh_dsa_shake_192s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192f)
    {PQH_COMP_SLH_DSA_SHAKE_192F, &pqh_pq_liboqs_slh_dsa_shake_192f,
     &pqh_pq_openssl_slh_dsa_shake_192f},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256s)
    {PQH_COMP_SLH_DSA_SHAKE_256S, &pqh_pq_liboqs_slh_dsa_shake_256s,
     &pqh_pq_openssl_slh_dsa_shake_256s},
#endif
#if defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256f)
    {PQH_COMP_SLH_DSA_SHAKE_256F, &pqh_pq_liboqs_slh_dsa_shake_256f,
     &pqh_pq_openssl_slh_dsa_shake_256f},
#endif
    {PQH_SIG_COMP__COUNT, NULL, NULL}, /* end */
};

static uint8_t pk[2][MAX_LEN], sk[2][MAX_LEN], ct[MAX_LEN], ss[2][64], sig[MAX_LEN];

/**
 * Checks one ML-KEM parameter set across the two backends.
 *
 * @param p the two implementations
 * @param m the component's sizes
 */
static void kem_interop(const PAIR *p, const PQH_KEM_COMP_META *m) {
    const PQH_COMP_KEM_IMPL *impl[2] = {p->liboqs, p->openssl};
    uint8_t seed[64];

    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(i * 7 + 1);
    }
    /* the same seed gives the same keys */
    for (int b = 0; b < 2; b++) {
        CHECK_EQ_INT(impl[b]->keypair_from_seed(impl[b]->h, pk[b], sk[b], seed), PQH_SUCCESS);
    }
    CHECK(memcmp(pk[0], pk[1], m->pk_len) == 0);
    CHECK(memcmp(sk[0], sk[1], m->sk_len) == 0);

    /* encapsulate with one backend, decapsulate with the other */
    for (int b = 0; b < 2; b++) {
        CHECK_EQ_INT(impl[b]->keypair(impl[b]->h, pk[b], sk[b]), PQH_SUCCESS);
        CHECK_EQ_INT(impl[b]->encaps(impl[b]->h, ct, ss[0], pk[b]), PQH_SUCCESS);
        CHECK_EQ_INT(impl[1 - b]->decaps(impl[1 - b]->h, ss[1], ct, sk[b]), PQH_SUCCESS);
        CHECK(memcmp(ss[0], ss[1], m->ss_len) == 0);

        /* implicit rejection gives the same pseudorandom secret in both */
        ct[0] ^= 1;
        CHECK_EQ_INT(impl[0]->decaps(impl[0]->h, ss[0], ct, sk[b]), PQH_SUCCESS);
        CHECK_EQ_INT(impl[1]->decaps(impl[1]->h, ss[1], ct, sk[b]), PQH_SUCCESS);
        CHECK(memcmp(ss[0], ss[1], m->ss_len) == 0);
    }
}

/**
 * Checks one ML-DSA parameter set across the two backends.
 *
 * @param p the two implementations
 * @param m the component's sizes
 */
static void sig_interop(const PAIR *p, const PQH_SIG_COMP_META *m) {
    const PQH_COMP_SIG_IMPL *impl[2] = {p->liboqs, p->openssl};
    static const uint8_t msg[] = "pqhybrid interop";
    static const uint8_t ctx[] = "context";
    size_t sig_len;

    for (int b = 0; b < 2; b++) {
        int o = 1 - b;
        CHECK_EQ_INT(impl[b]->keypair(impl[b]->h, pk[b], sk[b]), PQH_SUCCESS);
        for (size_t ctx_len = 0; ctx_len <= sizeof(ctx) - 1; ctx_len += sizeof(ctx) - 1) {
            CHECK_EQ_INT(
                impl[b]->sign(impl[b]->h, sig, &sig_len, msg, sizeof(msg) - 1, ctx, ctx_len, sk[b]),
                PQH_SUCCESS);
            CHECK(sig_len == m->sig_max_len);
            CHECK_EQ_INT(impl[o]->verify(impl[o]->h, msg, sizeof(msg) - 1, sig, sig_len, ctx,
                                         ctx_len, pk[b]),
                         PQH_SUCCESS);
            /* another context fails with both */
            CHECK_EQ_INT(impl[o]->verify(impl[o]->h, msg, sizeof(msg) - 1, sig, sig_len, ctx,
                                         ctx_len == 0 ? 1 : ctx_len - 1, pk[b]),
                         PQH_ERR_VERIFY);
            CHECK_EQ_INT(impl[b]->verify(impl[b]->h, msg, sizeof(msg) - 1, sig, sig_len, ctx,
                                         ctx_len == 0 ? 1 : ctx_len - 1, pk[b]),
                         PQH_ERR_VERIFY);
        }
    }
}

int main(void) {
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (const PAIR *p = kems; p->liboqs != NULL; p++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta((PQH_KEM_COMP_ID)p->id);
        kem_interop(p, m);
        printf("%s: liboqs and OpenSSL interoperate\n", m->name);
    }
    for (const PAIR *p = sigs; p->liboqs != NULL; p++) {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta((PQH_SIG_COMP_ID)p->id);
        if (pqh_test_skip_slow(m->name)) {
            printf("%s: left out (PQH_TEST_QUICK)\n", m->name);
            continue;
        }
        sig_interop(p, m);
        printf("%s: liboqs and OpenSSL interoperate\n", m->name);
    }
    PQH_destroy();
    return TEST_RESULT();
}

#else

int main(void) {
    printf("built without both PQ backends (PQH_TEST_INTEROP): skipped\n");
    return 77;
}

#endif
