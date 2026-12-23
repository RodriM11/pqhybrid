/* SPDX-License-Identifier: Apache-2.0 */

/* Conformance of every signature component in the build, whatever its backend
 * (docs/DESIGN.md, sections 7.3 and 15.2): sizes against the metadata, round trips over several
 * message lengths, rejection of tampered messages, signatures and keys, the context-string
 * rules, seed key generation, the public key of a private key, argument checks and the behaviour
 * before PQH_init().
 *
 * Usage: test_comp_sig [component name]. With a name, only that component is tested (CTest runs
 * one test per component, see tests/CMakeLists.txt); a component not in the build is skipped
 * (exit 77). With PQH_TEST_QUICK set, slow components are left out (pqh_test_skip_slow()). */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_sig/component_sig.h"

#define MAX 65536

static uint8_t pk[MAX], sk[MAX], pk2[MAX], sk2[MAX], sig[MAX], sig2[MAX], msg[2000], seed[MAX];

/* Bytes of a signature changed by the tampering check: the first and last SAMPLE_EDGE and
 * SAMPLE_SPREAD in between, at most 64 verifications per component. */
#define SAMPLE_EDGE   16
#define SAMPLE_SPREAD 32

/**
 * Runs every conformance check on one signature component.
 *
 * @param id an available signature component
 */
static void test_component(PQH_SIG_COMP_ID id) {
    const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(id);
    const PQH_COMP_SIG_IMPL *impl = pqh_comp_sig_table[id];
    static const size_t msg_lens[] = {0, 1, 64, 2000};
    static const uint8_t ctx[3] = {1, 2, 3};
    size_t sig_len, sig2_len;
    PQH_STATUS ret;

    printf("%s\n", m->name);
    CHECK(m->pk_len <= MAX && m->sk_len <= MAX && m->sig_max_len <= MAX);
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(i * 31 + 5);
    }
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, pk2, sk2), PQH_SUCCESS);
    CHECK(memcmp(pk, pk2, m->pk_len) != 0 && memcmp(sk, sk2, m->sk_len) != 0);

    for (size_t k = 0; k < sizeof(msg_lens) / sizeof(msg_lens[0]); k++) {
        size_t len = msg_lens[k];

        CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, len ? msg : NULL, len, NULL, 0, sk),
                     PQH_SUCCESS);
        CHECK(sig_len >= m->sig_min_len && sig_len <= m->sig_max_len);
        CHECK_EQ_INT(pqh_comp_sig_verify(id, len ? msg : NULL, len, sig, sig_len, NULL, 0, pk),
                     PQH_SUCCESS);
        /* wrong key */
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, len, sig, sig_len, NULL, 0, pk2), PQH_ERR_VERIFY);
        if (len > 0) { /* tampered message */
            msg[len - 1] ^= 1;
            CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, len, sig, sig_len, NULL, 0, pk),
                         PQH_ERR_VERIFY);
            msg[len - 1] ^= 1;
        }
    }

    /* a changed byte makes the signature fail: every byte of a short signature, and for longer
     * ones the first and last SAMPLE_EDGE bytes and SAMPLE_SPREAD bytes spread over the rest.
     * The components' own test suites check their signatures in depth; this shows that the whole
     * signature reaches them. Truncated or extended signatures fail. */
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, msg, 64, NULL, 0, sk), PQH_SUCCESS);
    const size_t edge = SAMPLE_EDGE, sampled = 2 * SAMPLE_EDGE + SAMPLE_SPREAD;
    for (size_t i = 0, step = sig_len > sampled ? (sig_len - 2 * edge) / SAMPLE_SPREAD : 1;
         i < sig_len; i += (i < edge || i + edge >= sig_len) ? 1 : step) {
        memcpy(sig2, sig, sig_len);
        sig2[i] ^= 0x01;
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig2, sig_len, NULL, 0, pk), PQH_ERR_VERIFY);
    }
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig, sig_len - 1, NULL, 0, pk), PQH_ERR_VERIFY);
    memcpy(sig2, sig, sig_len);
    sig2[sig_len] = 0;
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig2, sig_len + 1, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig, m->sig_max_len + 1, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig, 0, NULL, 0, pk), PQH_ERR_VERIFY);

    /* context strings: an empty one is no context; a non-empty one is never ignored */
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig2, &sig2_len, msg, 64, ctx, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig2, sig2_len, ctx, 0, pk), PQH_SUCCESS);
    ret = pqh_comp_sig_sign(id, sig2, &sig2_len, msg, 64, ctx, sizeof(ctx), sk);
    if (m->flags & PQH_COMP_F_CTX_STR) {
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig2, sig2_len, ctx, sizeof(ctx), pk),
                     PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig2, sig2_len, NULL, 0, pk), PQH_ERR_VERIFY);
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK_EQ_INT(sig2_len, 0);
        CHECK(pqh_all_zero(sig2, m->sig_max_len));
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 64, sig, sig_len, ctx, sizeof(ctx), pk),
                     PQH_ERR_UNSUPPORTED);
    }

    /* seed key generation */
    for (size_t i = 0; i < m->seed_len && i < MAX; i++) {
        seed[i] = (uint8_t)(i * 3 + 11);
    }
    ret = pqh_comp_sig_keypair_from_seed(id, pk, sk, seed);
    if ((m->flags & PQH_COMP_F_SEED_KEYGEN) && impl->keypair_from_seed != NULL) {
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_sig_keypair_from_seed(id, pk2, sk2, seed), PQH_SUCCESS);
        CHECK(memcmp(pk, pk2, m->pk_len) == 0 && memcmp(sk, sk2, m->sk_len) == 0);
        CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, msg, 10, NULL, 0, sk), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 10, sig, sig_len, NULL, 0, pk), PQH_SUCCESS);
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->keypair_from_seed == NULL);
    }

    /* public key of a private key */
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, pk, sk), PQH_SUCCESS);
    memset(pk2, 0, m->pk_len);
    ret = pqh_comp_sig_pk_from_sk(id, pk2, sk);
    if ((m->flags & PQH_COMP_F_PK_FROM_SK) && impl->pk_from_sk != NULL) {
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK(memcmp(pk, pk2, m->pk_len) == 0);
        CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(id, NULL, sk), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(id, pk2, NULL), PQH_ERR_INVALID_ARG);
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->pk_from_sk == NULL);
    }

    /* arguments */
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, NULL, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, NULL, &sig_len, msg, 1, NULL, 0, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, NULL, msg, 1, NULL, 0, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, NULL, 1, NULL, 0, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, msg, 1, NULL, 0, NULL), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, NULL, 1, sig, 8, NULL, 0, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 1, NULL, 8, NULL, 0, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, 1, sig, 8, NULL, 0, NULL), PQH_ERR_INVALID_ARG);
}

/**
 * Finds a signature component by name.
 *
 * @param name component name, as in components.def
 * @param[out] id its identifier, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_component(const char *name, PQH_SIG_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        if (strcmp(pqh_sig_comp_meta((PQH_SIG_COMP_ID)i)->name, name) == 0) {
            *id = (PQH_SIG_COMP_ID)i;
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    size_t sig_len = 1;
    int tested = 0;
    PQH_SIG_COMP_ID only = PQH_SIG_COMP__COUNT;

    if (argc > 2 || (argc == 2 && !find_component(argv[1], &only))) {
        fprintf(stderr, "usage: test_comp_sig [component name]\n");
        return 2;
    }
    if (only != PQH_SIG_COMP__COUNT &&
        (!pqh_comp_sig_available(only) || pqh_test_skip_slow(argv[1]))) {
        printf("%s not in this build, or left out (PQH_TEST_QUICK): skipped\n", argv[1]);
        return 77;
    }

    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        if (pqh_comp_sig_available((PQH_SIG_COMP_ID)i)) {
            CHECK_EQ_INT(pqh_comp_sig_sign((PQH_SIG_COMP_ID)i, sig, &sig_len, msg, 1, NULL, 0, sk),
                         PQH_ERR_NOT_INIT);
            CHECK_EQ_INT(sig_len, 0);
        }
    }
    CHECK_EQ_INT(pqh_comp_sig_keypair(PQH_SIG_COMP__COUNT, pk, sk), PQH_ERR_UNSUPPORTED);

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        if (pqh_comp_sig_available((PQH_SIG_COMP_ID)i) &&
            (only == PQH_SIG_COMP__COUNT || only == (PQH_SIG_COMP_ID)i) &&
            !pqh_test_skip_slow(pqh_sig_comp_meta((PQH_SIG_COMP_ID)i)->name)) {
            test_component((PQH_SIG_COMP_ID)i);
            tested++;
        }
    }
    printf("%d signature component(s) tested\n", tested);
    PQH_destroy();
    return TEST_RESULT();
}
