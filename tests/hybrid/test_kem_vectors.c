/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a hybrid KEM vector file (.rsp, from scripts/vectors/hybrid_kem.py) against the algorithm
 * it names, through the public API (docs/DESIGN.md, section 15.3). For each vector:
 *
 *   - the sizes of pk, sk, ct and ss are the algorithm's;
 *   - decapsulating ct with sk gives ss;
 *   - pk belongs to sk: a fresh encapsulation to pk decapsulates with sk to the same secret (the
 *     combiners bind the traditional public key, and ML-KEM rejects implicitly otherwise).
 *
 * Usage: test_kem_vectors <file.rsp>. An algorithm not in this build is skipped (exit 77). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"

/* Longest value of any algorithm (FrodoKEM's keys reach tens of KB). */
#define MAX_LEN                                                                                    \
    (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_CIPHERTEXT                                 \
         ? (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_SECRET_KEY                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY)                                                   \
         : (PQH_KEM_MAX_LENGTH_CIPHERTEXT > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_CIPHERTEXT                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY))

static uint8_t pk[MAX_LEN], sk[MAX_LEN], ct[MAX_LEN], ss[MAX_LEN], got[MAX_LEN], ct2[MAX_LEN],
    ss2[MAX_LEN];

/**
 * Decodes a hex field of a record.
 *
 * @param r the record
 * @param key field name
 * @param[out] out decoded bytes, at most MAX_LEN
 * @return The decoded length; 0 (and a failure) if the field is missing or not hex.
 */
static size_t field(const PQH_RSP *r, const char *key, uint8_t *out) {
    const char *v = pqh_rsp_get(r, key);
    size_t n = v != NULL ? pqh_test_unhex(out, MAX_LEN, v) : (size_t)-1;

    if (n == (size_t)-1) {
        fprintf(stderr, "tcId %s: bad or missing field '%s'\n", pqh_rsp_get(r, "tcId"), key);
        pqh_test_failures++;
        return 0;
    }
    return n;
}

/**
 * Runs one vector.
 *
 * @param kem the algorithm
 * @param r the record
 */
static void run(const PQH_KEM *kem, const PQH_RSP *r) {
    const char *tc = pqh_rsp_get(r, "tcId");
    size_t pk_len = field(r, "pk", pk), sk_len = field(r, "sk", sk), ct_len = field(r, "ct", ct),
           ss_len = field(r, "ss", ss);

    if (pk_len != kem->length_public_key || sk_len != kem->length_secret_key ||
        ct_len != kem->length_ciphertext || ss_len != kem->length_shared_secret) {
        fprintf(stderr, "tcId %s: sizes %zu/%zu/%zu/%zu, expected %zu/%zu/%zu/%zu\n", tc, pk_len,
                sk_len, ct_len, ss_len, kem->length_public_key, kem->length_secret_key,
                kem->length_ciphertext, kem->length_shared_secret);
        pqh_test_failures++;
        return;
    }
    if (PQH_KEM_decaps(kem, got, ct, sk) != PQH_SUCCESS || memcmp(got, ss, ss_len) != 0) {
        fprintf(stderr, "tcId %s: decapsulation does not give the expected secret\n", tc);
        pqh_test_failures++;
    }
    if (PQH_KEM_encaps(kem, ct2, ss2, pk) != PQH_SUCCESS ||
        PQH_KEM_decaps(kem, got, ct2, sk) != PQH_SUCCESS || memcmp(got, ss2, ss_len) != 0) {
        fprintf(stderr, "tcId %s: the public key does not match the secret key\n", tc);
        pqh_test_failures++;
    }
}

int main(int argc, char **argv) {
    PQH_RSP r;
    const char *name;
    PQH_KEM *kem;
    int n, cases = 0;

    if (argc != 2 || !pqh_rsp_open(&r, argv[1])) {
        fprintf(stderr, "usage: test_kem_vectors <file.rsp> (cannot read it)\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (name = pqh_rsp_get(&r, "algorithm")) == NULL) {
        fprintf(stderr, "%s: missing algorithm record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    if (!PQH_KEM_alg_is_enabled(name)) {
        printf("%s not in this build: skipped\n", name);
        pqh_rsp_close(&r);
        PQH_destroy();
        return 77;
    }
    kem = PQH_KEM_new(name);
    CHECK(kem != NULL);
    while (kem != NULL && (n = pqh_rsp_next(&r)) > 0) {
        run(kem, &r);
        cases++;
    }
    CHECK(cases > 0);
    printf("%s: %d vectors\n", name, cases);
    PQH_KEM_free(kem);
    pqh_rsp_close(&r);
    PQH_destroy();
    return TEST_RESULT();
}
