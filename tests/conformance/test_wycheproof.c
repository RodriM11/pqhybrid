/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a Wycheproof .rsp file (scripts/vectors/wycheproof.py) against the component it names,
 * through the uniform component API of the build's backend (docs/DESIGN.md, section 15.2).
 *
 *   decaps: valid      decapsulation succeeds with the expected shared secret
 *           invalid    decapsulation fails, and the shared-secret buffer is cleansed
 *           acceptable either outcome; a success must give the expected shared secret
 *   verify: valid      verification succeeds; invalid: it fails with PQH_ERR_VERIFY;
 *           acceptable either outcome
 *
 * Usage: test_wycheproof <file.rsp>. A component not in this build is skipped (exit 77). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"

#define SKIP    77
#define MAX_LEN 8192

static uint8_t a[MAX_LEN], b[MAX_LEN], c[MAX_LEN], got[MAX_LEN];

/**
 * Decodes a hexadecimal field of the current record, recording a failure if it is missing or
 * malformed.
 *
 * @param r reader positioned on a record
 * @param key field name
 * @param[out] out decoded bytes, at most MAX_LEN
 * @return The number of bytes decoded (0 on failure).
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
 * Looks up a KEM component by name.
 *
 * @param name component name, as in components.def
 * @param[out] id its identifier, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_kem(const char *name, PQH_KEM_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        if (strcmp(pqh_kem_comp_meta((PQH_KEM_COMP_ID)i)->name, name) == 0) {
            *id = (PQH_KEM_COMP_ID)i;
            return 1;
        }
    }
    return 0;
}

/**
 * Looks up a signature component by name.
 *
 * @param name component name, as in components.def
 * @param[out] id its identifier, set when found
 * @return 1 if found, 0 otherwise.
 */
static int find_sig(const char *name, PQH_SIG_COMP_ID *id) {
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        if (strcmp(pqh_sig_comp_meta((PQH_SIG_COMP_ID)i)->name, name) == 0) {
            *id = (PQH_SIG_COMP_ID)i;
            return 1;
        }
    }
    return 0;
}

/**
 * Runs one decapsulation vector and judges it by its expected result.
 *
 * @param id the component
 * @param r record with sk, ct and ss
 * @param result "valid", "invalid" or "acceptable"
 */
static void decaps_case(PQH_KEM_COMP_ID id, const PQH_RSP *r, const char *result) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
    size_t sk_len = field(r, "sk", a), ct_len = field(r, "ct", b), ss_len = field(r, "ss", c);
    PQH_STATUS ret;
    int match;

    if (sk_len != m->sk_len || ct_len != m->ct_len) {
        fprintf(stderr, "tcId %s: sizes do not match %s\n", pqh_rsp_get(r, "tcId"), m->name);
        pqh_test_failures++;
        return;
    }
    memset(got, 0xa5, m->ss_len);
    ret = pqh_comp_kem_decaps(id, got, b, a);
    match = ret == PQH_SUCCESS && ss_len == m->ss_len && memcmp(got, c, ss_len) == 0;
    if (strcmp(result, "valid") == 0     ? !match
        : strcmp(result, "invalid") == 0 ? ret == PQH_SUCCESS || !pqh_all_zero(got, m->ss_len)
                                         : (ret == PQH_SUCCESS && !match)) {
        fprintf(stderr, "tcId %s (%s): decaps returned %d%s\n", pqh_rsp_get(r, "tcId"), result,
                (int)ret, ret == PQH_SUCCESS && !match ? " with a wrong shared secret" : "");
        pqh_test_failures++;
    }
}

/**
 * Runs one verification vector and judges it by its expected result.
 *
 * @param id the component
 * @param r record with pk, msg and sig
 * @param result "valid", "invalid" or "acceptable"
 */
static void verify_case(PQH_SIG_COMP_ID id, const PQH_RSP *r, const char *result) {
    const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(id);
    size_t pk_len = field(r, "pk", a), msg_len = field(r, "msg", b), sig_len = field(r, "sig", c);
    PQH_STATUS ret;

    if (pk_len != m->pk_len) {
        fprintf(stderr, "tcId %s: public key size does not match %s\n", pqh_rsp_get(r, "tcId"),
                m->name);
        pqh_test_failures++;
        return;
    }
    ret = pqh_comp_sig_verify(id, b, msg_len, c, sig_len, NULL, 0, a);
    if (strcmp(result, "valid") == 0     ? ret != PQH_SUCCESS
        : strcmp(result, "invalid") == 0 ? ret != PQH_ERR_VERIFY
                                         : (ret != PQH_SUCCESS && ret != PQH_ERR_VERIFY)) {
        fprintf(stderr, "tcId %s (%s): verify returned %d\n", pqh_rsp_get(r, "tcId"), result,
                (int)ret);
        pqh_test_failures++;
    }
}

int main(int argc, char **argv) {
    PQH_RSP r;
    const char *component, *operation;
    PQH_KEM_COMP_ID kem = PQH_KEM_COMP__COUNT;
    PQH_SIG_COMP_ID sig = PQH_SIG_COMP__COUNT;
    int is_kem, n, cases = 0;

    if (argc != 2 || !pqh_rsp_open(&r, argv[1])) {
        fprintf(stderr, "usage: test_wycheproof <file.rsp> (cannot read it)\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (component = pqh_rsp_get(&r, "component")) == NULL ||
        (operation = pqh_rsp_get(&r, "operation")) == NULL) {
        fprintf(stderr, "%s: missing component/operation record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    is_kem = strcmp(operation, "decaps") == 0;
    if (is_kem ? !find_kem(component, &kem) : !find_sig(component, &sig)) {
        fprintf(stderr, "%s: unknown component '%s'\n", argv[1], component);
        pqh_rsp_close(&r);
        return 2;
    }
    if (is_kem ? !pqh_comp_kem_available(kem) : !pqh_comp_sig_available(sig)) {
        printf("%s not in this build: skipped\n", component);
        pqh_rsp_close(&r);
        return SKIP;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    while ((n = pqh_rsp_next(&r)) > 0) {
        const char *result = pqh_rsp_get(&r, "result");
        CHECK(result != NULL);
        if (result == NULL) {
            continue;
        }
        if (is_kem) {
            decaps_case(kem, &r, result);
        } else {
            verify_case(sig, &r, result);
        }
        cases++;
    }
    CHECK(n == 0);
    CHECK(cases > 0);
    printf("%s %s: %d cases\n", component, operation, cases);
    pqh_rsp_close(&r);
    PQH_destroy();
    return TEST_RESULT();
}
