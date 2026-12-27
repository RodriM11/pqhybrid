/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a key combiner known-answer file (.rsp, tests/vectors/combiners/) against the combiner it
 * names (docs/DESIGN.md, section 6.4; docs/constructions/kem/key_combiners.md). For each record
 * (algorithm, ds, raw, ct, ss): the combiner of that algorithm, with domain separator ds, applied
 * to the raw shared secret raw and the ciphertext ct, gives ss. The algorithm fixes the component
 * lengths the combiner frames raw and ct with; raw and ct must have its lengths. A record whose
 * algorithm is not in this build is skipped.
 *
 * Usage: test_combiner_vectors <file.rsp>. A file none of whose algorithms is in this build is
 * skipped (exit 77). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "kem/key_combiners/key_combiners.h"

#define MAX_LEN 65536

static uint8_t ds[MAX_LEN], raw[MAX_LEN], ct[MAX_LEN], ss[64], out[64];

/**
 * Decodes a hex field of a record.
 *
 * @param r the record
 * @param key field name
 * @param[out] buf decoded bytes, at most MAX_LEN
 * @param[out] len their number
 * @return 1 if the field is present and hex, 0 otherwise (reported).
 */
static int field(const PQH_RSP *r, const char *key, uint8_t *buf, size_t *len) {
    const char *v = pqh_rsp_get(r, key);
    size_t n = v != NULL ? pqh_test_unhex(buf, MAX_LEN, v) : (size_t)-1;

    if (n == (size_t)-1) {
        fprintf(stderr, "tcId %s: bad or missing field '%s'\n", pqh_rsp_get(r, "tcId"), key);
        pqh_test_failures++;
        return 0;
    }
    *len = n;
    return 1;
}

/**
 * Runs one record.
 *
 * @param combiner the combiner's name
 * @param r the record
 * @return 1 if it ran, 0 if its algorithm is not in this build.
 */
static int run(const char *combiner, const PQH_RSP *r) {
    const char *tc = pqh_rsp_get(r, "tcId");
    const char *alg = pqh_rsp_get(r, "algorithm");
    size_t ds_len = 0, raw_len = 0, ct_len = 0, ss_len = 0;
    PQH_KEM *kem;

    if (alg == NULL) {
        fprintf(stderr, "tcId %s: missing field 'algorithm'\n", tc);
        pqh_test_failures++;
        return 1;
    }
    if (!PQH_KEM_alg_is_enabled(alg)) {
        return 0;
    }
    if (!field(r, "ds", ds, &ds_len) || !field(r, "raw", raw, &raw_len) ||
        !field(r, "ct", ct, &ct_len) || !field(r, "ss", ss, &ss_len)) {
        return 1;
    }
    kem = PQH_KEM_new_with_combiner(alg, combiner, ds, ds_len);
    if (kem == NULL) {
        fprintf(stderr, "tcId %s: no %s with %s\n", tc, alg, combiner);
        pqh_test_failures++;
        return 1;
    }
    if (raw_len != kem->key_combiner->raw_ss_len || ct_len != kem->key_combiner->ct_len ||
        ss_len != kem->length_shared_secret) {
        fprintf(stderr, "tcId %s: lengths %zu/%zu/%zu, expected %zu/%zu/%zu\n", tc, raw_len, ct_len,
                ss_len, kem->key_combiner->raw_ss_len, kem->key_combiner->ct_len,
                kem->length_shared_secret);
        pqh_test_failures++;
    } else if (pqh_key_combiner_derive(kem->key_combiner, out, raw, ct) != PQH_SUCCESS ||
               memcmp(out, ss, ss_len) != 0) {
        fprintf(stderr, "tcId %s: the combiner does not give ss\n", tc);
        pqh_test_failures++;
    }
    PQH_KEM_free(kem);
    return 1;
}

int main(int argc, char **argv) {
    PQH_RSP r;
    const char *combiner;
    int ran = 0, records = 0;

    if (argc != 2 || !pqh_rsp_open(&r, argv[1])) {
        fprintf(stderr, "usage: test_combiner_vectors <file.rsp> (cannot read it)\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (combiner = pqh_rsp_get(&r, "combiner")) == NULL) {
        fprintf(stderr, "%s: missing combiner record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK(pqh_key_combiner_method_find(combiner) != NULL);
    while (pqh_rsp_next(&r) > 0) {
        ran += run(combiner, &r);
        records++;
    }
    CHECK(records > 0);
    printf("%s: %d of %d records\n", combiner, ran, records);
    pqh_rsp_close(&r);
    PQH_destroy();
    if (records > 0 && ran == 0 && pqh_test_failures == 0) {
        return 77;
    }
    return TEST_RESULT();
}
