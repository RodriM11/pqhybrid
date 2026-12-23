/* SPDX-License-Identifier: Apache-2.0 */

/* What pqhybrid relies on of every signature component in the build, whatever its backend
 * (docs/DESIGN.md, sections 7.3 and 15.2). The schemes themselves are tested by their backends'
 * own suites and checked against their specifications by the vector files; this test checks
 * pqhybrid's wrapper and the component's declared properties:
 *
 *   - sizes within the metadata and a round trip, with an empty and a non-empty message;
 *   - errors mapped as the constructions expect: an invalid signature (wrong key, a changed last
 *     byte) and a signature of the wrong length give PQH_ERR_VERIFY;
 *   - the context-string rules;
 *   - each declared flag (SEED_KEYGEN, PK_FROM_SK) working, deterministically, and an undeclared
 *     one returning PQH_ERR_UNSUPPORTED.
 *
 * The argument checks and the behaviour before PQH_init(), the same for every component, are in
 * tests/unit/test_components.c.
 *
 * Usage: test_comp_sig [component name]. With a name, only that component is tested (CTest runs
 * one test per component, see tests/CMakeLists.txt); a component not in the build is skipped
 * (exit 77). With PQH_TEST_QUICK set, slow components are left out (pqh_test_skip_slow()). */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_sig/component_sig.h"

/* Largest value of any component: OV-V-pkc-skc's 446992-byte public key. */
#define MAX (512 * 1024)

static uint8_t pk[MAX], sk[MAX], pk2[MAX], sk2[MAX], sig[MAX], sig2[MAX], msg[64], seed[MAX];

/**
 * Runs the checks on one signature component.
 *
 * @param id an available signature component
 */
static void test_component(PQH_SIG_COMP_ID id) {
    const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(id);
    const PQH_COMP_SIG_IMPL *impl = pqh_comp_sig_table[id];
    static const uint8_t ctx[3] = {1, 2, 3};
    size_t sig_len, sig2_len;
    PQH_STATUS ret;

    printf("%s\n", m->name);
    CHECK(m->pk_len <= MAX && m->sk_len <= MAX && m->sig_max_len < MAX);
    if (m->pk_len > MAX || m->sk_len > MAX || m->sig_max_len >= MAX) {
        return; /* the buffers cannot hold its values */
    }
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(i * 31 + 5);
    }

    /* round trip: an empty message, then a non-empty one */
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, NULL, 0, NULL, 0, sk), PQH_SUCCESS);
    CHECK(sig_len >= m->sig_min_len && sig_len <= m->sig_max_len);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, NULL, 0, sig, sig_len, NULL, 0, pk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_sign(id, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk), PQH_SUCCESS);
    CHECK(sig_len >= m->sig_min_len && sig_len <= m->sig_max_len);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig, sig_len, NULL, 0, pk), PQH_SUCCESS);

    /* errors: another key pair's public key; a changed last byte (the whole signature reaches
     * the backend); a truncated, extended, too long or empty signature */
    CHECK_EQ_INT(pqh_comp_sig_keypair(id, pk2, sk2), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig, sig_len, NULL, 0, pk2),
                 PQH_ERR_VERIFY);
    memcpy(sig2, sig, sig_len);
    sig2[sig_len - 1] ^= 0x01;
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig2, sig_len, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig, sig_len - 1, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    memcpy(sig2, sig, sig_len);
    sig2[sig_len] = 0;
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig2, sig_len + 1, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig, m->sig_max_len + 1, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(id, msg, sizeof(msg), sig, 0, NULL, 0, pk), PQH_ERR_VERIFY);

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
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->pk_from_sk == NULL);
    }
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
