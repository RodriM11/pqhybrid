/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners (docs/DESIGN.md, section 6.4):
 *
 *   - known answers of every combiner through the combiners of two algorithms, computed
 *     independently (Python hashlib/hmac and pycryptodome's KMAC256) from K = 01, 02, ...,
 *     c = (7i + 3) mod 256 and domain_sep "pqhybrid:test:combiner": X25519MLKEM768, two
 *     components, and HQCKEM192MLKEM768X25519, three, so that the -OTHERS combiner leaves out a
 *     middle ciphertext (skipped in a build without the algorithm); for HKDF-SHA256-CT also a
 *     40,000-byte domain separator, longer than OpenSSL's HKDF accepts as info (32 KiB), which
 *     the combiner never passes to it;
 *   - PQH_KEM_new_with_combiner() on every raw-secret algorithm and combiner: object fields, the
 *     component lengths against the algorithm's lengths, encapsulation and decapsulation agree,
 *     the output is the combiner applied to the raw secret and the ciphertext, and tampering with
 *     the first or last byte of any component's ciphertext changes it; the default and a caller's
 *     domain separator;
 *   - refusals: algorithms with their own combiner, unknown names, NULL arguments, a domain
 *     separator too long for KMAC256-CT.
 *
 * With PQH_TEST_QUICK set (Valgrind), every combiner still runs, on the first raw-secret
 * algorithm of each configuration (tests/common/quick.h). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/quick.h"
#include "../common/test.h"
#include "kem/kem_layout.h"
#include "kem/key_combiners/key_combiners.h"

#define MAX 65536

/* Known answers, computed independently (file comment), for two algorithms: X25519MLKEM768
 * (K 32 + 32 bytes, c 1088 + 32 bytes) and HQCKEM192MLKEM768X25519 (K 32 + 32 + 32 bytes,
 * c 8978 + 1088 + 32 bytes), with K = 01, 02, ... and c = (7i + 3) mod 256. */
static const struct {
    const char *alg;
    const char *name;
    const char *out;
} kat[] = {
    {"X25519MLKEM768", "SHA3-256-CT",
     "f6147032fc731a1e41b92432f57346adf134bec8c678525637a606df0b0c3da7"},
    {"X25519MLKEM768", "HKDF-SHA256-CT",
     "82a04c79bd262e6dd86e738b188dd481d0ad6af658e560c7b06b63904a93f0e3"},
    {"X25519MLKEM768", "KMAC256-CT",
     "0a669bfa158813ef7bb010845ed82a1513b5be268c2e1cee5a24489d228ffc90"},
    {"X25519MLKEM768", "KMAC256-PRF-XOR-CT",
     "8174c7404b5688479bc1e29d9c40cce2af580d3d0bf7612f524cc39a42ccccc0"},
    {"X25519MLKEM768", "HMAC-SHA256-PRF-XOR-CT",
     "3e313ec9eb13b81c5142ad7917b5a3c1b2049827fb0c0dbd518771b9448fe26a"},
    {"X25519MLKEM768", "HMAC-SHA256-PRF-XOR-CT-OTHERS",
     "da98ca55485a13608e593871be5f2aef7582ca537c1e2fa719786aecb5cff36f"},
    {"HQCKEM192MLKEM768X25519", "SHA3-256-CT",
     "2539f8f3e45b6c78c4c7bf0aa6077f5a77a10163b3d756180a3d638d9a818687"},
    {"HQCKEM192MLKEM768X25519", "HKDF-SHA256-CT",
     "92569889cc832b2201f5da173c2d1bfa99259638161b152ac287cf5146fb80be"},
    {"HQCKEM192MLKEM768X25519", "KMAC256-CT",
     "5088e08046a2817c0cc717c65a57661783bdcfe71858b012e8b8b8cabe1b66a3"},
    {"HQCKEM192MLKEM768X25519", "KMAC256-PRF-XOR-CT",
     "9fefd6ec948239c951cc3c398655d0d2d9f7a7ca5e74e7fe5aa4f1ed49ecee86"},
    {"HQCKEM192MLKEM768X25519", "HMAC-SHA256-PRF-XOR-CT",
     "8a671ed8b4e7f6e0966bb5aac657e1c259b3b3a3f8491f1c41b90ad5a908860e"},
    {"HQCKEM192MLKEM768X25519", "HMAC-SHA256-PRF-XOR-CT-OTHERS",
     "75dfa343c1093eeafc4a1549693a20530a1856cc486e6fea7a70defd2fcebc00"},
};

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[64], ss2[64], raw[256], expect[64];

/**
 * Applies an algorithm's combiner to the known-answer input of its lengths.
 *
 * @param alg algorithm name
 * @param name combiner name
 * @param ds domain separator
 * @param ds_len its length
 * @param[out] out 32 bytes
 * @return 1 if derived, 0 if the algorithm is not in this build, -1 if the combiner could not be
 *         made or failed.
 */
static int kat_derive(const char *alg, const char *name, const uint8_t *ds, size_t ds_len,
                      uint8_t *out) {
    PQH_KEM *kem = PQH_KEM_new_with_combiner(alg, name, ds, ds_len);
    int ret = -1;

    if (kem == NULL) {
        PQH_KEM *raw_kem = PQH_KEM_new(alg);
        ret = raw_kem == NULL ? 0 : -1;
        PQH_KEM_free(raw_kem);
        return ret;
    }
    for (size_t i = 0; i < kem->key_combiner->raw_ss_len; i++) {
        raw[i] = (uint8_t)(i + 1);
    }
    for (size_t i = 0; i < kem->key_combiner->ct_len; i++) {
        ct[i] = (uint8_t)(i * 7 + 3);
    }
    ret = pqh_key_combiner_derive(kem->key_combiner, out, raw, ct) == PQH_SUCCESS ? 1 : -1;
    PQH_KEM_free(kem);
    return ret;
}

/* Known answers of each combiner. */
static void test_kat(void) {
    static const char ds[] = "pqhybrid:test:combiner";
    uint8_t out[32];
    int run = 0;

    CHECK(PQH_KEM_combiner_count() == 6);
    for (size_t i = 0; i < PQH_KEM_combiner_count(); i++) {
        CHECK(strcmp(PQH_KEM_combiner_identifier(i), kat[i].name) == 0);
        const PQH_KEY_COMBINER_METHOD *m = pqh_key_combiner_method_find(kat[i].name);
        CHECK(m != NULL && m->out_len == 32);
    }
    for (size_t i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
        int r = kat_derive(kat[i].alg, kat[i].name, (const uint8_t *)ds, sizeof(ds) - 1, out);

        CHECK(r >= 0);
        if (r == 1) {
            pqh_test_unhex(expect, sizeof(expect), kat[i].out);
            CHECK(memcmp(out, expect, 32) == 0);
            run++;
        }
    }
    {
        static uint8_t long_ds[40000];
        int r;

        for (size_t i = 0; i < sizeof(long_ds); i++) {
            long_ds[i] = (uint8_t)(i * 13 + 5);
        }
        r = kat_derive("X25519MLKEM768", "HKDF-SHA256-CT", long_ds, sizeof(long_ds), out);
        CHECK(r >= 0);
        pqh_test_unhex(expect, sizeof(expect),
                       "613ab73a36e8adf730618e4a91bfc1c196c617c3eb31a5f3629706c5d20f450a");
        CHECK(r != 1 || memcmp(out, expect, 32) == 0);
    }
    printf("%d known answers\n", run);
    CHECK(PQH_KEM_combiner_identifier(PQH_KEM_combiner_count()) == NULL);
    CHECK(pqh_key_combiner_method_find("SHA3-256") == NULL &&
          pqh_key_combiner_method_find(NULL) == NULL);
}

/**
 * One raw-secret algorithm with one combiner.
 *
 * @param alg algorithm name
 * @param combiner combiner name
 */
static void test_combined(const char *alg, const char *combiner) {
    PQH_KEM *raw_kem = PQH_KEM_new(alg);
    PQH_KEM *kem = PQH_KEM_new_with_combiner(alg, combiner, NULL, 0);
    PQH_KEM *custom = PQH_KEM_new_with_combiner(alg, combiner, (const uint8_t *)"app", 3);
    const PQH_KEY_COMBINER_METHOD *cb = pqh_key_combiner_method_find(combiner);
    char ds[128];

    CHECK(raw_kem != NULL && kem != NULL && custom != NULL && cb != NULL);
    if (raw_kem == NULL || kem == NULL || custom == NULL || cb == NULL) {
        goto end;
    }
    CHECK(kem->raw_shared_secret == 0 && kem->standard == 0);
    CHECK(strcmp(kem->combiner, combiner) == 0 && raw_kem->combiner == NULL);
    CHECK(kem->length_shared_secret == 32);
    CHECK(kem->length_public_key == raw_kem->length_public_key &&
          kem->length_ciphertext == raw_kem->length_ciphertext);

    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, 32) == 0);

    /* the output is the combiner over the raw secret and the ciphertext, with the default domain
     * separator "pqhybrid:" || name || ":" || combiner */
    CHECK_EQ_INT(PQH_KEM_decaps(raw_kem, raw, ct, sk), PQH_SUCCESS);
    snprintf(ds, sizeof(ds), "pqhybrid:%s:%s", alg, combiner);
    /* the object's combiner holds its method, the raw secret's length and its separator */
    CHECK(kem->key_combiner->method == cb && raw_kem->key_combiner == NULL);
    CHECK(kem->key_combiner->raw_ss_len == raw_kem->length_shared_secret);
    {
        /* a length per component, adding up to the secret and the ciphertext */
        const PQH_KEY_COMBINER *kc = kem->key_combiner;
        size_t ss_sum = 0, ct_sum = 0;

        CHECK(kc->n >= 2 && kc->n <= PQH_LAYOUT_MAX_PARTS);
        for (size_t i = 0; i < kc->n && i < PQH_LAYOUT_MAX_PARTS; i++) {
            ss_sum += kc->ss_part_len[i];
            ct_sum += kc->ct_part_len[i];
        }
        CHECK(ss_sum == raw_kem->length_shared_secret && ct_sum == raw_kem->length_ciphertext);
        CHECK(kc->ct_len == raw_kem->length_ciphertext);
    }
    CHECK(kem->key_combiner->domain_sep_len == strlen(ds) &&
          memcmp(kem->key_combiner->domain_sep, ds, strlen(ds)) == 0);
    CHECK(custom->key_combiner->domain_sep_len == 3 &&
          memcmp(custom->key_combiner->domain_sep, "app", 3) == 0);
    CHECK_EQ_INT(pqh_key_combiner_derive(kem->key_combiner, expect, raw, ct), PQH_SUCCESS);
    CHECK(memcmp(ss, expect, 32) == 0);

    /* another domain separator, another key */
    CHECK_EQ_INT(PQH_KEM_decaps(custom, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, 32) != 0);

    /* every component's ciphertext is bound: changing its first or last byte changes the key
     * (or fails), also for the combiner that leaves ci out of the i-th PRF */
    for (size_t i = 0, start = 0; i < kem->key_combiner->n; i++) {
        size_t len = kem->key_combiner->ct_part_len[i];

        for (int end = 0; end < 2; end++) {
            size_t at = start + (end ? len - 1 : 0);
            ct[at] ^= 0x80;
            if (PQH_KEM_decaps(kem, ss2, ct, sk) == PQH_SUCCESS) {
                CHECK(memcmp(ss, ss2, 32) != 0);
            }
            ct[at] ^= 0x80;
        }
        start += len;
    }
end:
    PQH_KEM_free(raw_kem);
    PQH_KEM_free(kem);
    PQH_KEM_free(custom);
}

/* Refusals of PQH_KEM_new_with_combiner(). */
static void test_refusals(void) {
    static uint8_t long_ds[513];

    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        PQH_KEM *kem = PQH_KEM_new(PQH_KEM_alg_identifier(i));
        if (kem != NULL && !kem->raw_shared_secret) {
            CHECK(PQH_KEM_new_with_combiner(kem->method_name, "SHA3-256-CT", NULL, 0) == NULL);
        }
        PQH_KEM_free(kem);
    }
    CHECK(PQH_KEM_new_with_combiner(NULL, "SHA3-256-CT", NULL, 0) == NULL);
    CHECK(PQH_KEM_new_with_combiner("no such algorithm", "SHA3-256-CT", NULL, 0) == NULL);
    if (PQH_KEM_alg_is_enabled("X25519MLKEM768")) {
        PQH_KEM *kem;
        CHECK(PQH_KEM_new_with_combiner("X25519MLKEM768", NULL, NULL, 0) == NULL);
        CHECK(PQH_KEM_new_with_combiner("X25519MLKEM768", "SHA3", NULL, 0) == NULL);
        CHECK(PQH_KEM_new_with_combiner("X25519MLKEM768", "KMAC256-CT", long_ds, sizeof(long_ds)) ==
              NULL);
        kem =
            PQH_KEM_new_with_combiner("X25519MLKEM768", "KMAC256-CT", long_ds, sizeof(long_ds) - 1);
        CHECK(kem != NULL);
        PQH_KEM_free(kem);
        kem = PQH_KEM_new_with_combiner("X25519MLKEM768", "SHA3-256-CT", long_ds, 0);
        CHECK(kem != NULL && kem->key_combiner->domain_sep_len == 0); /* an empty one is allowed */
        PQH_KEM_free(kem);
    }
}

/**
 * Quick mode's choice of a raw-secret algorithm (tests/common/quick.h): whether one already run
 * has the same construction and components of the same kinds in order, read from its ciphertext
 * layout. Records the algorithm as run when it is chosen.
 *
 * @param kem the algorithm's object
 * @param[out] same the name of the algorithm already run with the same configuration, or NULL
 * @return 1 to leave the algorithm out, 0 to run it (always 0 outside quick mode).
 */
static int quick_skip(const PQH_KEM *kem, const char **same) {
    static struct {
        const char *name, *construction;
        size_t n;
        PQH_KEM_COMP_ID comp[PQH_LAYOUT_MAX_PARTS];
    } run[64];
    static size_t n_run = 0;
    PQH_KEM_COMP_ID comp[PQH_LAYOUT_MAX_PARTS];
    PQH_KEM_LAYOUT layout;

    *same = NULL;
    if (!pqh_test_quick()) {
        return 0;
    }
    CHECK_EQ_INT(pqh_kem_layout(kem->method_name, PQH_KEM_VALUE_CT, &layout), PQH_SUCCESS);
    for (size_t i = 0; i < layout.count; i++) {
        comp[i] = (PQH_KEM_COMP_ID)layout.part[i].component;
    }
    for (size_t r = 0; r < n_run; r++) {
        if (strcmp(run[r].construction, kem->construction) == 0 && run[r].n == layout.count &&
            pqh_test_same_kem_kinds(run[r].comp, comp, layout.count)) {
            *same = run[r].name;
            return 1;
        }
    }
    CHECK(n_run < sizeof(run) / sizeof(run[0]));
    if (n_run < sizeof(run) / sizeof(run[0])) {
        run[n_run].name = kem->method_name;
        run[n_run].construction = kem->construction;
        run[n_run].n = layout.count;
        memcpy(run[n_run].comp, comp, sizeof(comp));
        n_run++;
    }
    return 0;
}

int main(void) {
    int tested = 0;

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_kat();
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        PQH_KEM *kem = PQH_KEM_new(PQH_KEM_alg_identifier(i));
        const char *same = NULL;

        if (kem != NULL && kem->raw_shared_secret && quick_skip(kem, &same)) {
            printf("%s: skipped (quick mode: same configuration as %s)\n", kem->method_name, same);
        } else if (kem != NULL && kem->raw_shared_secret) {
            for (size_t j = 0; j < PQH_KEM_combiner_count(); j++) {
                test_combined(kem->method_name, PQH_KEM_combiner_identifier(j));
            }
            tested++;
        }
        PQH_KEM_free(kem);
    }
    printf("%d raw-secret algorithms with %zu combiners\n", tested, PQH_KEM_combiner_count());
    test_refusals();
    PQH_destroy();
    return TEST_RESULT();
}
