/* SPDX-License-Identifier: Apache-2.0 */

/* OpenSSL backend specifics (docs/DESIGN.md, sections 9.3, 13 and 13.1): the minimum version;
 * pqhybrid's own library context, created by PQH_init() and freed by PQH_destroy(); repeated
 * initialisation; the application's entries in the OpenSSL error queue left untouched; and
 * backend errors reported as log records (ERROR for failures, DEBUG for rejected input). */

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/backend/openssl_helpers.h"
#include "common/component_kem/component_kem.h"
#include "common/log.h"

static uint8_t pk[128], sk[128], ct[128], ss[128];

/* The minimum version holds for the headers compiled with and for the library loaded. */
static void test_version(void) {
    CHECK(OPENSSL_VERSION_NUMBER >= PQH_OPENSSL_MIN_VERSION_NUMBER);
    CHECK(OpenSSL_version_num() >= (unsigned long)PQH_OPENSSL_MIN_VERSION_NUMBER);
    CHECK(PQH_OPENSSL_MIN_VERSION_NUMBER == 0x30500000L);
}

/* The library context exists exactly between PQH_init() and PQH_destroy(), survives repeated
 * initialisation and can be recreated. */
static void test_library_context(void) {
    CHECK(pqh_openssl_libctx() == NULL);
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK(pqh_openssl_libctx() != NULL);
    CHECK(pqh_openssl_libctx() != OSSL_LIB_CTX_get0_global_default());
    for (int i = 0; i < PQH_OSSL_MD__COUNT; i++) {
        CHECK(pqh_openssl_md((PQH_OSSL_MD)i) != NULL);
    }
    /* a second pqh_openssl_init() creates nothing; PQH_init() itself never makes one */
    {
        OSSL_LIB_CTX *ctx = pqh_openssl_libctx();
        CHECK_EQ_INT(pqh_openssl_init(), PQH_SUCCESS);
        CHECK(pqh_openssl_libctx() == ctx);
        CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
        CHECK(pqh_openssl_libctx() == ctx);
    }
    PQH_destroy();
    CHECK(pqh_openssl_libctx() == NULL);
    CHECK(pqh_openssl_md(PQH_OSSL_MD_SHA256) == NULL);
    pqh_openssl_cleanup(); /* a second cleanup does nothing */
    CHECK(pqh_openssl_libctx() == NULL);

    /* initialise, use and destroy several times */
    for (int round = 0; round < 3; round++) {
        CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_COMP_X25519, pk, sk), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_encaps(PQH_COMP_X25519, ct, ss, pk), PQH_SUCCESS);
        PQH_destroy();
    }
}

/* Failing and succeeding operations leave the application's OpenSSL errors untouched. With
 * error marks (PQH_OPENSSL_ERROR_MARKS) pqhybrid's own errors are removed; without, the failing
 * operation's errors follow the application's in the queue. */
static void test_error_queue(void) {
    unsigned long mine;

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, 42);
    mine = ERR_peek_last_error();
    CHECK(mine != 0);

    /* a failing operation (an off-curve point) and a successful one */
    CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_COMP_ECDH_P256, pk, sk), PQH_SUCCESS);
    memcpy(ct, pk, 65);
    ct[64] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(PQH_COMP_ECDH_P256, ss, ct, sk), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_kem_encaps(PQH_COMP_ECDH_P256, ct, ss, pk), PQH_SUCCESS);

#if defined(PQH_OPENSSL_ERROR_MARKS)
    /* the application's entry is still the only one */
    CHECK(ERR_peek_last_error() == mine);
    CHECK(ERR_get_error() == mine);
    CHECK(ERR_get_error() == 0);
#else
    /* the application's entry is still first, followed by the failure's */
    CHECK(ERR_get_error() == mine);
    CHECK(ERR_get_error() != 0);
    ERR_clear_error();
#endif
    PQH_destroy();
}

#if defined(PQH_LOGGING)
static int n_error, n_debug;

/**
 * Log callback counting the OpenSSL backend's ERROR and DEBUG records.
 *
 * @param r the record
 * @param user unused
 */
static void capture(const PQH_LOG_RECORD *r, void *user) {
    (void)user;
    if (strcmp(r->component, "backend/openssl") != 0) {
        return;
    }
    if (r->level == PQH_LOG_ERROR) {
        n_error++;
    } else if (r->level == PQH_LOG_DEBUG) {
        n_debug++;
    }
}

/* Rejected peer input is logged at DEBUG, a backend failure at ERROR. */
static void test_log_records(void) {
    CHECK_EQ_INT(PQH_set_log_callback(capture, NULL), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_set_log_level(PQH_LOG_DEBUG), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_COMP_ECDH_P256, pk, sk), PQH_SUCCESS);
    n_error = n_debug = 0;

    /* rejected input from a peer: DEBUG only */
    memcpy(ct, pk, 65);
    ct[64] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(PQH_COMP_ECDH_P256, ss, ct, sk), PQH_ERROR);
    CHECK_EQ_INT(n_error, 0);
    CHECK_EQ_INT(n_debug, 1);

    /* an unusable private key: ERROR */
    ERR_clear_error();
    memset(sk, 0, 32);
    CHECK_EQ_INT(pqh_comp_kem_decaps(PQH_COMP_ECDH_P256, ss, pk, sk), PQH_ERROR);
    CHECK_EQ_INT(n_error, 1);

    CHECK_EQ_INT(PQH_set_log_callback(NULL, NULL), PQH_SUCCESS);
    PQH_destroy();
}
#endif

int main(void) {
    if (!pqh_comp_kem_available(PQH_COMP_X25519) || !pqh_comp_kem_available(PQH_COMP_ECDH_P256)) {
        printf("OpenSSL classical components not in this build: skipped\n");
        return 77;
    }
    test_version();
    test_library_context();
    test_error_queue();
#if defined(PQH_LOGGING)
    test_log_records();
#endif
    return TEST_RESULT();
}
