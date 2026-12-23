/* SPDX-License-Identifier: Apache-2.0 */

/* Generated component metadata (docs/DESIGN.md, section 7.1), and the checks of the component
 * dispatchers (component_kem.c, component_sig.c), which are the same for every component: an
 * unknown component, the behaviour before PQH_init(), and NULL arguments, including those of the
 * flag-specific operations, on one available component each. The dispatchers reject these before
 * reaching the backend, so the buffers are not used. */

#include <stdio.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"
#include "common/components/components.h"

static uint8_t a[16], b[16], c[16];

/**
 * Finds an available KEM component whose implementation provides an operation.
 *
 * @param flag a component flag the component must carry and implement, or 0 for any
 * @param[out] id the component, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_kem(unsigned int flag, PQH_KEM_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        const PQH_COMP_KEM_IMPL *impl = pqh_comp_kem_table[i];
        if (!pqh_comp_kem_available((PQH_KEM_COMP_ID)i) ||
            (pqh_kem_comp_meta((PQH_KEM_COMP_ID)i)->flags & flag) != flag) {
            continue;
        }
        if ((flag == PQH_COMP_F_SEED_KEYGEN && impl->keypair_from_seed == NULL) ||
            (flag == PQH_COMP_F_PK_FROM_SK && impl->pk_from_sk == NULL) ||
            (flag == PQH_COMP_F_ENCAPS_DERAND && impl->encaps_derand == NULL)) {
            continue;
        }
        *id = (PQH_KEM_COMP_ID)i;
        return 1;
    }
    return 0;
}

/**
 * Finds an available signature component whose implementation provides an operation.
 *
 * @param flag a component flag the component must carry and implement, or 0 for any
 * @param[out] id the component, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_sig(unsigned int flag, PQH_SIG_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        const PQH_COMP_SIG_IMPL *impl = pqh_comp_sig_table[i];
        if (!pqh_comp_sig_available((PQH_SIG_COMP_ID)i) ||
            (pqh_sig_comp_meta((PQH_SIG_COMP_ID)i)->flags & flag) != flag) {
            continue;
        }
        if ((flag == PQH_COMP_F_SEED_KEYGEN && impl->keypair_from_seed == NULL) ||
            (flag == PQH_COMP_F_PK_FROM_SK && impl->pk_from_sk == NULL)) {
            continue;
        }
        *id = (PQH_SIG_COMP_ID)i;
        return 1;
    }
    return 0;
}

/** Checks the generated metadata of every component. */
static void test_metadata(void) {
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta((PQH_KEM_COMP_ID)i);
        CHECK(m != NULL && m->name != NULL);
        CHECK(((m->flags & PQH_COMP_F_SEED_KEYGEN) != 0) == (m->seed_len > 0));
    }
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta((PQH_SIG_COMP_ID)i);
        CHECK(m != NULL && m->name != NULL);
        CHECK(m->sig_min_len <= m->sig_max_len);
        CHECK(((m->flags & PQH_COMP_F_VARLEN_SIG) != 0) == (m->sig_min_len != m->sig_max_len));
    }
    CHECK(pqh_kem_comp_meta(PQH_KEM_COMP__COUNT) == NULL);
    CHECK(pqh_sig_comp_meta(PQH_SIG_COMP__COUNT) == NULL);
}

/** Checks the dispatchers before PQH_init(): every operation of an available component fails. */
static void test_before_init(void) {
    PQH_KEM_COMP_ID k;
    PQH_SIG_COMP_ID s;
    size_t len = 1;

    CHECK(!pqh_comp_kem_available(PQH_KEM_COMP__COUNT));
    CHECK(!pqh_comp_sig_available(PQH_SIG_COMP__COUNT));
    CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_KEM_COMP__COUNT, a, b), PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(pqh_comp_sig_keypair(PQH_SIG_COMP__COUNT, a, b), PQH_ERR_UNSUPPORTED);
    if (find_kem(0, &k)) {
        CHECK_EQ_INT(pqh_comp_kem_keypair(k, a, b), PQH_ERR_NOT_INIT);
        CHECK_EQ_INT(pqh_comp_kem_encaps(k, a, b, c), PQH_ERR_NOT_INIT);
        CHECK_EQ_INT(pqh_comp_kem_decaps(k, a, b, c), PQH_ERR_NOT_INIT);
    }
    if (find_sig(0, &s)) {
        CHECK_EQ_INT(pqh_comp_sig_keypair(s, a, b), PQH_ERR_NOT_INIT);
        CHECK_EQ_INT(pqh_comp_sig_sign(s, a, &len, b, 1, NULL, 0, c), PQH_ERR_NOT_INIT);
        CHECK_EQ_INT(len, 0);
        CHECK_EQ_INT(pqh_comp_sig_verify(s, a, 1, b, 8, NULL, 0, c), PQH_ERR_NOT_INIT);
    }
}

/** Checks the dispatchers' rejection of NULL arguments, after PQH_init(). */
static void test_arguments(void) {
    PQH_KEM_COMP_ID k;
    PQH_SIG_COMP_ID s;
    size_t len = 0;

    if (find_kem(0, &k)) {
        CHECK_EQ_INT(pqh_comp_kem_keypair(k, NULL, b), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_keypair(k, a, NULL), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps(k, NULL, b, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps(k, a, NULL, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps(k, a, b, NULL), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_decaps(k, NULL, b, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_decaps(k, a, NULL, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_decaps(k, a, b, NULL), PQH_ERR_INVALID_ARG);
    }
    if (find_kem(PQH_COMP_F_SEED_KEYGEN, &k)) {
        CHECK_EQ_INT(pqh_comp_kem_keypair_from_seed(k, a, b, NULL), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_keypair_from_seed(k, NULL, b, c), PQH_ERR_INVALID_ARG);
    }
    if (find_kem(PQH_COMP_F_PK_FROM_SK, &k)) {
        CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(k, NULL, b), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(k, a, NULL), PQH_ERR_INVALID_ARG);
    }
    if (find_kem(PQH_COMP_F_ENCAPS_DERAND, &k)) {
        CHECK_EQ_INT(pqh_comp_kem_encaps_derand(k, NULL, a, b, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps_derand(k, a, NULL, b, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps_derand(k, a, b, NULL, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_kem_encaps_derand(k, a, b, c, NULL), PQH_ERR_INVALID_ARG);
    }
    if (find_sig(0, &s)) {
        CHECK_EQ_INT(pqh_comp_sig_keypair(s, NULL, b), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_sign(s, NULL, &len, b, 1, NULL, 0, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_sign(s, a, NULL, b, 1, NULL, 0, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_sign(s, a, &len, NULL, 1, NULL, 0, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_sign(s, a, &len, b, 1, NULL, 0, NULL), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_verify(s, NULL, 1, a, 8, NULL, 0, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_verify(s, a, 1, NULL, 8, NULL, 0, c), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_verify(s, a, 1, b, 8, NULL, 0, NULL), PQH_ERR_INVALID_ARG);
    }
    if (find_sig(PQH_COMP_F_SEED_KEYGEN, &s)) {
        CHECK_EQ_INT(pqh_comp_sig_keypair_from_seed(s, a, b, NULL), PQH_ERR_INVALID_ARG);
    }
    if (find_sig(PQH_COMP_F_PK_FROM_SK, &s)) {
        CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(s, NULL, b), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(s, a, NULL), PQH_ERR_INVALID_ARG);
    }
}

int main(void) {
    test_metadata();
    test_before_init();
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_arguments();
    PQH_destroy();
    return TEST_RESULT();
}
