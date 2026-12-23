/* SPDX-License-Identifier: Apache-2.0 */

/* What pqhybrid relies on of every KEM component in the build, whatever its backend
 * (docs/DESIGN.md, sections 7.3 and 15.2). The schemes themselves are tested by their backends'
 * own suites and checked against their specifications by the vector files; this test checks
 * pqhybrid's wrapper and the component's declared properties:
 *
 *   - sizes within the buffers and a round trip;
 *   - a changed ciphertext gives another shared secret (implicit rejection) or an error with a
 *     cleansed output, as the constructions expect;
 *   - each declared flag (SEED_KEYGEN, PK_FROM_SK, ENCAPS_DERAND) working, deterministically,
 *     and an undeclared one returning PQH_ERR_UNSUPPORTED.
 *
 * The argument checks and the behaviour before PQH_init(), the same for every component, are in
 * tests/unit/test_components.c.
 *
 * Usage: test_comp_kem [component name]: every KEM component in the build, or the one named
 * (skipped, exit 77, if it is not in the build). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/rand/rand.h"

#define MAX 65536

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[MAX], ss2[MAX];
static uint8_t pk2[MAX], sk2[MAX], ct2[MAX], seed[MAX];

/**
 * Runs every conformance check on one KEM component.
 *
 * @param id an available KEM component
 */
static void test_component(PQH_KEM_COMP_ID id) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
    const PQH_COMP_KEM_IMPL *impl = pqh_comp_kem_table[id];
    PQH_STATUS ret;

    printf("%s\n", m->name);
    if (!(m->pk_len <= MAX && m->sk_len <= MAX && m->ct_len <= MAX && m->ss_len <= MAX)) {
        CHECK(!"component sizes exceed the test buffers");
        return;
    }

    /* round trip */
    CHECK_EQ_INT(pqh_comp_kem_keypair(id, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_encaps(id, ct, ss, pk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_decaps(id, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, m->ss_len) == 0);

    /* a changed ciphertext (the lowest bit of its last byte, which every encoding uses: X25519
     * masks only bit 255, RFC 7748) gives an error, with a cleansed output, or another secret */
    memcpy(ct2, ct, m->ct_len);
    ct2[m->ct_len - 1] ^= 0x01;
    ret = pqh_comp_kem_decaps(id, ss2, ct2, sk);
    CHECK(ret != PQH_SUCCESS || memcmp(ss, ss2, m->ss_len) != 0);
    if (ret != PQH_SUCCESS) {
        CHECK(pqh_all_zero(ss2, m->ss_len));
    }

    /* seed key generation: deterministic, consistent with the other operations, and offered
     * exactly by the components whose standard defines it (when the backend implements it) */
    for (size_t i = 0; i < m->seed_len && i < MAX; i++) {
        seed[i] = (uint8_t)(i * 7 + 1);
    }
    ret = pqh_comp_kem_keypair_from_seed(id, pk, sk, seed);
    if ((m->flags & PQH_COMP_F_SEED_KEYGEN) && impl->keypair_from_seed != NULL) {
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_keypair_from_seed(id, pk2, sk2, seed), PQH_SUCCESS);
        CHECK(memcmp(pk, pk2, m->pk_len) == 0 && memcmp(sk, sk2, m->sk_len) == 0);
        seed[0] ^= 1;
        CHECK_EQ_INT(pqh_comp_kem_keypair_from_seed(id, pk2, sk2, seed), PQH_SUCCESS);
        CHECK(memcmp(pk, pk2, m->pk_len) != 0);
        CHECK_EQ_INT(pqh_comp_kem_encaps(id, ct, ss, pk), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_decaps(id, ss2, ct, sk), PQH_SUCCESS);
        CHECK(memcmp(ss, ss2, m->ss_len) == 0);
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->keypair_from_seed == NULL);
    }

    /* public key of a private key: that of the key pair, and offered exactly by the components
     * whose standard defines it (when the backend implements it) */
    CHECK_EQ_INT(pqh_comp_kem_keypair(id, pk, sk), PQH_SUCCESS);
    memset(pk2, 0, m->pk_len);
    ret = pqh_comp_kem_pk_from_sk(id, pk2, sk);
    if ((m->flags & PQH_COMP_F_PK_FROM_SK) && impl->pk_from_sk != NULL) {
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK(memcmp(pk, pk2, m->pk_len) == 0);
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->pk_from_sk == NULL);
    }

    /* derandomised encapsulation: the same coins give the same ciphertext and secret, which
     * decapsulates; offered exactly by the components whose standard defines it (when the backend
     * implements it). The coins are a private key of the component where they have its length
     * (XDH, ECDH: the ephemeral private key), else random bytes. */
    if (m->coins_len == m->sk_len) {
        CHECK_EQ_INT(pqh_comp_kem_keypair(id, pk2, seed), PQH_SUCCESS);
    } else {
        CHECK_EQ_INT(pqh_randombytes(seed, m->coins_len), PQH_SUCCESS);
    }
    ret = pqh_comp_kem_encaps_derand(id, ct, ss, pk, seed);
    if ((m->flags & PQH_COMP_F_ENCAPS_DERAND) && impl->encaps_derand != NULL) {
        CHECK(m->coins_len > 0);
        CHECK_EQ_INT(ret, PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_encaps_derand(id, ct2, ss2, pk, seed), PQH_SUCCESS);
        CHECK(memcmp(ct, ct2, m->ct_len) == 0 && memcmp(ss, ss2, m->ss_len) == 0);
        CHECK_EQ_INT(pqh_comp_kem_decaps(id, ss2, ct, sk), PQH_SUCCESS);
        CHECK(memcmp(ss, ss2, m->ss_len) == 0);
        if (m->coins_len == m->sk_len) {
            CHECK(memcmp(ct, pk2, m->ct_len) == 0); /* ct is the ephemeral public key */
        }
    } else {
        CHECK_EQ_INT(ret, PQH_ERR_UNSUPPORTED);
        CHECK(impl->encaps_derand == NULL);
    }
}

/**
 * Finds a KEM component by name.
 *
 * @param name component name, as in components.def
 * @param[out] id its identifier, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_component(const char *name, PQH_KEM_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        if (strcmp(pqh_kem_comp_meta((PQH_KEM_COMP_ID)i)->name, name) == 0) {
            *id = (PQH_KEM_COMP_ID)i;
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int tested = 0;
    PQH_KEM_COMP_ID only = PQH_KEM_COMP__COUNT;

    if (argc > 2 || (argc == 2 && !find_component(argv[1], &only))) {
        fprintf(stderr, "usage: test_comp_kem [component name]\n");
        return 2;
    }
    if (only != PQH_KEM_COMP__COUNT && !pqh_comp_kem_available(only)) {
        printf("%s not in this build: skipped\n", argv[1]);
        return 77;
    }

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        if (pqh_comp_kem_available((PQH_KEM_COMP_ID)i) &&
            (only == PQH_KEM_COMP__COUNT || only == (PQH_KEM_COMP_ID)i)) {
            test_component((PQH_KEM_COMP_ID)i);
            tested++;
        }
    }
    printf("%d KEM component(s) tested\n", tested);
    PQH_destroy();
    return TEST_RESULT();
}
