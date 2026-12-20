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
 * Without both backends the test is skipped (exit 77). */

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
typedef struct {
    const char *name;
    const void *liboqs;
    const void *openssl;
} PAIR;

#define KEM_PAIR(text, id)                                                                         \
    { text, &pqh_pq_liboqs_##id, &pqh_pq_openssl_##id }
#define SIG_PAIR(text, id)                                                                         \
    { text, &pqh_pq_liboqs_##id, &pqh_pq_openssl_##id }

PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_ml_kem_512, pqh_pq_openssl_ml_kem_512,
    pqh_pq_liboqs_ml_kem_768, pqh_pq_openssl_ml_kem_768, pqh_pq_liboqs_ml_kem_1024,
    pqh_pq_openssl_ml_kem_1024;
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_ml_dsa_44, pqh_pq_openssl_ml_dsa_44,
    pqh_pq_liboqs_ml_dsa_65, pqh_pq_openssl_ml_dsa_65, pqh_pq_liboqs_ml_dsa_87,
    pqh_pq_openssl_ml_dsa_87;
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_slh_dsa_sha2_128s,
    pqh_pq_openssl_slh_dsa_sha2_128s, pqh_pq_liboqs_slh_dsa_sha2_128f,
    pqh_pq_openssl_slh_dsa_sha2_128f, pqh_pq_liboqs_slh_dsa_sha2_192s,
    pqh_pq_openssl_slh_dsa_sha2_192s, pqh_pq_liboqs_slh_dsa_sha2_192f,
    pqh_pq_openssl_slh_dsa_sha2_192f, pqh_pq_liboqs_slh_dsa_sha2_256s,
    pqh_pq_openssl_slh_dsa_sha2_256s, pqh_pq_liboqs_slh_dsa_sha2_256f,
    pqh_pq_openssl_slh_dsa_sha2_256f, pqh_pq_liboqs_slh_dsa_shake_128s,
    pqh_pq_openssl_slh_dsa_shake_128s, pqh_pq_liboqs_slh_dsa_shake_128f,
    pqh_pq_openssl_slh_dsa_shake_128f, pqh_pq_liboqs_slh_dsa_shake_192s,
    pqh_pq_openssl_slh_dsa_shake_192s, pqh_pq_liboqs_slh_dsa_shake_192f,
    pqh_pq_openssl_slh_dsa_shake_192f, pqh_pq_liboqs_slh_dsa_shake_256s,
    pqh_pq_openssl_slh_dsa_shake_256s, pqh_pq_liboqs_slh_dsa_shake_256f,
    pqh_pq_openssl_slh_dsa_shake_256f;

static const PAIR kems[] = {
    KEM_PAIR("ML-KEM-512", ml_kem_512),
    KEM_PAIR("ML-KEM-768", ml_kem_768),
    KEM_PAIR("ML-KEM-1024", ml_kem_1024),
};
static const PAIR sigs[] = {
    SIG_PAIR("ML-DSA-44", ml_dsa_44),
    SIG_PAIR("ML-DSA-65", ml_dsa_65),
    SIG_PAIR("ML-DSA-87", ml_dsa_87),
    SIG_PAIR("SLH-DSA-SHA2-128s", slh_dsa_sha2_128s),
    SIG_PAIR("SLH-DSA-SHA2-128f", slh_dsa_sha2_128f),
    SIG_PAIR("SLH-DSA-SHA2-192s", slh_dsa_sha2_192s),
    SIG_PAIR("SLH-DSA-SHA2-192f", slh_dsa_sha2_192f),
    SIG_PAIR("SLH-DSA-SHA2-256s", slh_dsa_sha2_256s),
    SIG_PAIR("SLH-DSA-SHA2-256f", slh_dsa_sha2_256f),
    SIG_PAIR("SLH-DSA-SHAKE-128s", slh_dsa_shake_128s),
    SIG_PAIR("SLH-DSA-SHAKE-128f", slh_dsa_shake_128f),
    SIG_PAIR("SLH-DSA-SHAKE-192s", slh_dsa_shake_192s),
    SIG_PAIR("SLH-DSA-SHAKE-192f", slh_dsa_shake_192f),
    SIG_PAIR("SLH-DSA-SHAKE-256s", slh_dsa_shake_256s),
    SIG_PAIR("SLH-DSA-SHAKE-256f", slh_dsa_shake_256f),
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
    for (size_t i = 0; i < sizeof(kems) / sizeof(kems[0]); i++) {
        PQH_KEM_COMP_ID id = (PQH_KEM_COMP_ID)(PQH_COMP_ML_KEM_512 + i);
        kem_interop(&kems[i], pqh_kem_comp_meta(id));
        printf("%s: liboqs and OpenSSL interoperate\n", kems[i].name);
    }
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        PQH_SIG_COMP_ID id = (PQH_SIG_COMP_ID)(PQH_COMP_ML_DSA_44 + i);
        CHECK(strcmp(pqh_sig_comp_meta(id)->name, sigs[i].name) == 0);
        if (pqh_test_skip_slow(sigs[i].name)) {
            printf("%s: left out (PQH_TEST_QUICK)\n", sigs[i].name);
            continue;
        }
        sig_interop(&sigs[i], pqh_sig_comp_meta(id));
        printf("%s: liboqs and OpenSSL interoperate\n", sigs[i].name);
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
