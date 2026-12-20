/* SPDX-License-Identifier: Apache-2.0 */

/* Public KEM API (docs/DESIGN.md, sections 5.2-5.4), exercised with a test-only template. */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "kem/kem_internal.h"

static int fail_next = 0;

/**
 * Fake key generation writing fixed bytes.
 *
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_ERROR when fail_next is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_keypair(uint8_t *pk, uint8_t *sk) {
    memset(pk, 0x11, 8);
    memset(sk, 0x22, 16);
    return fail_next ? PQH_ERROR : PQH_SUCCESS;
}

/**
 * Fake encapsulation writing fixed bytes (ct copies pk).
 *
 * @param[out] ct ciphertext
 * @param[out] ss shared secret
 * @param pk public key
 * @return PQH_ERROR when fail_next is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    memcpy(ct, pk, 8);
    memset(ss, 0x33, 4);
    return fail_next ? PQH_ERROR : PQH_SUCCESS;
}

/**
 * Fake decapsulation writing fixed bytes.
 *
 * @param[out] ss shared secret
 * @param ct ciphertext (unused)
 * @param sk secret key (unused)
 * @return PQH_ERROR when fail_next is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    (void)ct;
    (void)sk;
    memset(ss, 0x33, 4);
    return fail_next ? PQH_ERROR : PQH_SUCCESS;
}

static const PQH_KEM fake_template = {
    .method_name = "TEST-KEM",
    .construction = "test",
    .spec = "none",
    .spec_version = "0",
    .standard = 0,
    .raw_shared_secret = 0,
    .length_public_key = 8,
    .length_secret_key = 16,
    .length_ciphertext = 8,
    .length_shared_secret = 4,
    .keypair = fake_keypair,
    .encaps = fake_encaps,
    .decaps = fake_decaps,
};

/* Algorithm enumeration of the (empty) generated table. */
static void test_enumeration(void) {
    /* No algorithm is shipped yet: the build exposes none. */
    CHECK_EQ_INT(PQH_KEM_alg_count(), pqh_kem_template_count);
    CHECK(PQH_KEM_alg_identifier(PQH_KEM_alg_count()) == NULL);
    CHECK(!PQH_KEM_alg_is_enabled("TEST-KEM"));
    CHECK(!PQH_KEM_alg_is_enabled(NULL));
    CHECK(PQH_KEM_new("TEST-KEM") == NULL);
    CHECK(PQH_KEM_new(NULL) == NULL);
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        CHECK(name != NULL && PQH_KEM_alg_is_enabled(name));
    }
}

/* Objects cannot be created before PQH_init(). */
static void test_requires_init(void) {
    CHECK(pqh_kem_new_from_template(&fake_template) == NULL);
}

/* Argument checks and cleansing on failure of the public KEM functions. */
static void test_operations(void) {
    uint8_t pk[8], sk[16], ct[8], ss[4], ss2[4];
    PQH_KEM *kem = pqh_kem_new_from_template(&fake_template);

    CHECK(kem != NULL);
    if (kem == NULL) {
        return;
    }
    CHECK(strcmp(kem->method_name, "TEST-KEM") == 0);
    CHECK(kem != &fake_template);

    fail_next = 0;
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, sizeof(ss)) == 0);

    /* failures cleanse secret outputs */
    fail_next = 1;
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_ERROR);
    CHECK(pqh_all_zero(sk, sizeof(sk)));
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_ERROR);
    CHECK(pqh_all_zero(ss, sizeof(ss)));
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_ERROR);
    CHECK(pqh_all_zero(ss2, sizeof(ss2)));
    fail_next = 0;

    /* invalid arguments */
    CHECK_EQ_INT(PQH_KEM_keypair(NULL, pk, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_keypair(kem, NULL, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, NULL), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, NULL, ss, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, NULL, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, NULL), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, NULL, ct, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss, NULL, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss, ct, NULL), PQH_ERR_INVALID_ARG);

    PQH_KEM_free(kem);
    PQH_KEM_free(NULL);
}

int main(void) {
    test_requires_init();
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_enumeration();
    test_operations();
    PQH_destroy();
    return TEST_RESULT();
}
