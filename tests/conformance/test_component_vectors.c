/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a component vector file (.rsp, from scripts/vectors/wycheproof.py or acvp.py) against the
 * component it names, through the uniform component API of the build's backend
 * (docs/DESIGN.md, sections 15.2-15.3). Operations:
 *
 *   decaps            valid: decapsulation succeeds with the expected shared secret;
 *                     invalid: it fails and the shared-secret buffer is cleansed;
 *                     acceptable: either, but a success gives the expected shared secret
 *   verify            valid: verification succeeds; invalid: PQH_ERR_VERIFY; acceptable: either.
 *                     An optional ctx field is the context string.
 *   keygen_from_seed  seed key generation gives the expected public and secret keys
 *   decaps_key_check  decapsulation (of an all-zero ciphertext) succeeds exactly for a valid
 *                     secret key
 *   encaps_key_check  encapsulation succeeds exactly for a valid public key
 *
 * Usage: test_component_vectors <file.rsp>. A component not in this build, or keygen_from_seed
 * for a backend without seed key generation, is skipped (exit 77). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"

#define SKIP 77
/* Largest decoded field: OV-V-pkc-skc's 446992-byte public key. */
#define MAX_LEN (512 * 1024)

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
    size_t ctx_len;
    PQH_STATUS ret;

    if (pk_len != m->pk_len) {
        fprintf(stderr, "tcId %s: public key size does not match %s\n", pqh_rsp_get(r, "tcId"),
                m->name);
        pqh_test_failures++;
        return;
    }
    ctx_len = pqh_rsp_get(r, "ctx") != NULL ? field(r, "ctx", got) : 0;
    ret = pqh_comp_sig_verify(id, b, msg_len, c, sig_len, got, ctx_len, a);
    if (strcmp(result, "valid") == 0     ? ret != PQH_SUCCESS
        : strcmp(result, "invalid") == 0 ? ret != PQH_ERR_VERIFY
                                         : (ret != PQH_SUCCESS && ret != PQH_ERR_VERIFY)) {
        fprintf(stderr, "tcId %s (%s): verify returned %d\n", pqh_rsp_get(r, "tcId"), result,
                (int)ret);
        pqh_test_failures++;
    }
}

/**
 * Runs one seed key-generation vector of a KEM or signature component.
 *
 * @param kem the KEM component, or PQH_KEM_COMP__COUNT for a signature component
 * @param sig the signature component, when kem is PQH_KEM_COMP__COUNT
 * @param r record with seed, pk and sk
 */
static void keygen_case(PQH_KEM_COMP_ID kem, PQH_SIG_COMP_ID sig, const PQH_RSP *r) {
    size_t seed_len = field(r, "seed", a), pk_len = field(r, "pk", b), sk_len = field(r, "sk", c);
    static uint8_t pk[MAX_LEN], sk[MAX_LEN];
    size_t want_seed, want_pk, want_sk;
    PQH_STATUS ret;

    if (kem != PQH_KEM_COMP__COUNT) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(kem);
        want_seed = m->seed_len, want_pk = m->pk_len, want_sk = m->sk_len;
    } else {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(sig);
        want_seed = m->seed_len, want_pk = m->pk_len, want_sk = m->sk_len;
    }
    if (seed_len != want_seed || pk_len != want_pk || sk_len != want_sk) {
        fprintf(stderr, "tcId %s: sizes do not match the component\n", pqh_rsp_get(r, "tcId"));
        pqh_test_failures++;
        return;
    }
    ret = kem != PQH_KEM_COMP__COUNT ? pqh_comp_kem_keypair_from_seed(kem, pk, sk, a)
                                     : pqh_comp_sig_keypair_from_seed(sig, pk, sk, a);
    if (ret != PQH_SUCCESS || memcmp(pk, b, pk_len) != 0 || memcmp(sk, c, sk_len) != 0) {
        fprintf(stderr, "tcId %s: keygen_from_seed returned %d%s\n", pqh_rsp_get(r, "tcId"),
                (int)ret, ret == PQH_SUCCESS ? " with other keys" : "");
        pqh_test_failures++;
    }
}

/**
 * Runs one key-check vector of a KEM component: the operation using the key succeeds exactly
 * when the key is valid.
 *
 * @param id the component
 * @param r record with sk (decapsulation key check) or pk (encapsulation key check)
 * @param result "valid" or "invalid"
 * @param decaps 1 for the decapsulation-key check, 0 for the encapsulation-key check
 */
static void key_check_case(PQH_KEM_COMP_ID id, const PQH_RSP *r, const char *result, int decaps) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
    size_t len = field(r, decaps ? "sk" : "pk", a);
    PQH_STATUS ret;

    if (len != (decaps ? m->sk_len : m->pk_len)) {
        fprintf(stderr, "tcId %s: key size does not match %s\n", pqh_rsp_get(r, "tcId"), m->name);
        pqh_test_failures++;
        return;
    }
    memset(b, 0, m->ct_len);
    ret = decaps ? pqh_comp_kem_decaps(id, got, b, a) : pqh_comp_kem_encaps(id, b, got, a);
    if ((ret == PQH_SUCCESS) != (strcmp(result, "valid") == 0)) {
        fprintf(stderr, "tcId %s (%s): %s returned %d\n", pqh_rsp_get(r, "tcId"), result,
                decaps ? "decaps" : "encaps", (int)ret);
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
        fprintf(stderr, "usage: test_component_vectors <file.rsp> (cannot read it)\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (component = pqh_rsp_get(&r, "component")) == NULL ||
        (operation = pqh_rsp_get(&r, "operation")) == NULL) {
        fprintf(stderr, "%s: missing component/operation record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    is_kem = find_kem(component, &kem);
    if (!is_kem && !find_sig(component, &sig)) {
        fprintf(stderr, "%s: unknown component '%s'\n", argv[1], component);
        pqh_rsp_close(&r);
        return 2;
    }
    if (is_kem ? !pqh_comp_kem_available(kem) : !pqh_comp_sig_available(sig)) {
        printf("%s not in this build: skipped\n", component);
        pqh_rsp_close(&r);
        return SKIP;
    }
    if (strcmp(operation, "keygen_from_seed") == 0 &&
        (is_kem ? pqh_comp_kem_table[kem]->keypair_from_seed
                : pqh_comp_sig_table[sig]->keypair_from_seed) == NULL) {
        printf("%s: the backend has no seed key generation: skipped\n", component);
        pqh_rsp_close(&r);
        return SKIP;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    while ((n = pqh_rsp_next(&r)) > 0) {
        const char *result = pqh_rsp_get(&r, "result");

        if (strcmp(operation, "keygen_from_seed") == 0) {
            keygen_case(is_kem ? kem : PQH_KEM_COMP__COUNT, sig, &r);
        } else if (result == NULL) {
            fprintf(stderr, "tcId %s: no result\n", pqh_rsp_get(&r, "tcId"));
            pqh_test_failures++;
        } else if (is_kem && strcmp(operation, "decaps") == 0) {
            decaps_case(kem, &r, result);
        } else if (is_kem && strcmp(operation, "decaps_key_check") == 0) {
            key_check_case(kem, &r, result, 1);
        } else if (is_kem && strcmp(operation, "encaps_key_check") == 0) {
            key_check_case(kem, &r, result, 0);
        } else if (!is_kem && strcmp(operation, "verify") == 0) {
            verify_case(sig, &r, result);
        } else {
            fprintf(stderr, "%s: operation '%s' does not apply to %s\n", argv[1], operation,
                    component);
            pqh_rsp_close(&r);
            return 2;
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
