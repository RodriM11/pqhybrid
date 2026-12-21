/* SPDX-License-Identifier: Apache-2.0 */

/* liboqs backend specifics (docs/DESIGN.md, sections 9.2, 9.3 and 13.1): the minimum version;
 * repeated initialisation and destruction, which never calls OQS_destroy(); and liboqs failures
 * reported as log records (DEBUG for a rejected encapsulation key, ERROR for an unusable
 * decapsulation key). Skipped (exit 77) unless liboqs is the PQ backend. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "common/component_kem/component_kem.h"

#if defined(PQH_PQ_BACKEND_LIBOQS) && defined(PQH_COMP_ENABLED_ML_KEM_768)

#include <oqs/oqs.h>

#include "../common/test.h"

/* ML-KEM-768: ek is t (1152 bytes) || rho; dk is dk_pke (1152) || ek || H(ek) || z */
#define EK_LEN   1184
#define DK_LEN   2400
#define CT_LEN   1088
#define H_OFFSET (1152 + EK_LEN)

static uint8_t pk[EK_LEN], sk[DK_LEN], ct[CT_LEN], ss[32];

/* The minimum version holds for the headers compiled with and for the library loaded. */
static void test_version(void) {
    unsigned major, minor, patch;

    CHECK(sscanf(OQS_version(), "%u.%u.%u", &major, &minor, &patch) == 3);
    CHECK(major * 10000 + minor * 100 + patch >= PQH_LIBOQS_MIN_VERSION_NUMBER);
    CHECK(strcmp(PQH_LIBOQS_MIN_VERSION_TEXT, "0.17.0") == 0);
}

/* Initialisation is repeatable, and liboqs keeps working after PQH_destroy(), since pqhybrid
 * does not call OQS_destroy() (other liboqs users in the process are unaffected). */
static void test_lifecycle(void) {
    for (int round = 0; round < 3; round++) {
        CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
        CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_COMP_ML_KEM_768, pk, sk), PQH_SUCCESS);
        CHECK_EQ_INT(pqh_comp_kem_encaps(PQH_COMP_ML_KEM_768, ct, ss, pk), PQH_SUCCESS);
        PQH_destroy();
    }
    {
        OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        CHECK(kem != NULL);
        if (kem != NULL) {
            CHECK(OQS_KEM_keypair(kem, pk, sk) == OQS_SUCCESS);
            OQS_KEM_free(kem);
        }
    }
}

#if defined(PQH_LOGGING)
static int n_error, n_debug;

/**
 * Log callback counting the liboqs backend's ERROR and DEBUG records.
 *
 * @param r the record
 * @param user unused
 */
static void capture(const PQH_LOG_RECORD *r, void *user) {
    (void)user;
    if (strcmp(r->component, "backend/liboqs") != 0) {
        return;
    }
    if (r->level == PQH_LOG_ERROR) {
        n_error++;
    } else if (r->level == PQH_LOG_DEBUG) {
        n_debug++;
    }
}

/* An encapsulation key failing the FIPS 203 modulus check is rejected peer input (DEBUG); a
 * decapsulation key failing the FIPS 203 hash check is a failure (ERROR). */
static void test_log_records(void) {
    CHECK_EQ_INT(PQH_set_log_callback(capture, NULL), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_set_log_level(PQH_LOG_DEBUG), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_keypair(PQH_COMP_ML_KEM_768, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_encaps(PQH_COMP_ML_KEM_768, ct, ss, pk), PQH_SUCCESS);
    n_error = n_debug = 0;

    /* first coefficient 4095 >= q */
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    CHECK_EQ_INT(pqh_comp_kem_encaps(PQH_COMP_ML_KEM_768, ct, ss, pk), PQH_ERROR);
    CHECK_EQ_INT(n_error, 0);
    CHECK_EQ_INT(n_debug, 1);

    sk[H_OFFSET] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(PQH_COMP_ML_KEM_768, ss, ct, sk), PQH_ERROR);
    CHECK_EQ_INT(n_error, 1);
    CHECK(pqh_all_zero(ss, sizeof(ss)));

    CHECK_EQ_INT(PQH_set_log_callback(NULL, NULL), PQH_SUCCESS);
    PQH_destroy();
}
#endif

int main(void) {
    test_version();
    test_lifecycle();
#if defined(PQH_LOGGING)
    test_log_records();
#endif
    return TEST_RESULT();
}

#else

int main(void) {
    printf("liboqs is not the PQ backend of this build: skipped\n");
    return 77;
}

#endif
