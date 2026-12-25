/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners (docs/DESIGN.md, section 6.4):
 *
 *   - known answers per combiner, computed independently (Python hashlib/hmac and pycryptodome's
 *     KMAC256) from K = 01..40, c = (7i + 3) mod 256 for i < 100, domain_sep
 *     "pqhybrid:test:combiner", with two components (K split 32 + 32, c split 60 + 40); for the
 *     HMAC-SHA256 PRF-then-XOR combiners also three (K 20 + 20 + 24, c 30 + 30 + 40), so that a
 *     middle ciphertext is left out; for HKDF-SHA256-CT also a 40,000-byte domain separator,
 *     longer than OpenSSL's HKDF accepts as info (32 KiB), which the combiner never passes to it;
 *   - PQH_KEM_new_with_combiner() on every raw-secret algorithm and combiner: object fields, the
 *     component lengths against the algorithm's lengths, encapsulation and decapsulation agree,
 *     the output is the combiner applied to the raw secret and the ciphertext, and tampering with
 *     the first or last byte of any component's ciphertext changes it; the default and a caller's
 *     domain separator;
 *   - refusals: algorithms with their own combiner, unknown names, NULL arguments, a domain
 *     separator too long for KMAC256-CT, and directly given lengths for no component or more
 *     than PQH_LAYOUT_MAX_PARTS. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "kem/key_combiners/key_combiners.h"

#define MAX 65536

static const struct {
    const char *name;
    const char *out;
} kat[] = {
    {"SHA3-256-CT", "316f4a79fe5800385d156cf2c66bdb2eea8a1f1099d3478d8c3a40cbc7fa12a7"},
    {"HKDF-SHA256-CT", "c86a1309d5a652ce64672e613bed06df23e3d4125b04d91b7ed3f25dfa048baa"},
    {"KMAC256-CT", "4ea4ecb0b2959be26b38c5badc1fd5ddf18e5fe9d15cab2702f9f7439e1a13dd"},
    {"KMAC256-PRF-XOR-CT", "5907281fa8bc3918fe8b9c464e43240179d77177aa80a1aa24c8ef5781fd395b"},
    {"HMAC-SHA256-PRF-XOR-CT", "67667a1f7b42e690660703c46e289d216d9636e5ad0942f6794f53192e0664c8"},
    {"HMAC-SHA256-PRF-XOR-CT-OTHERS",
     "87e62be522d709e0a868ab07b88302e5cfa8a5c9f11c1c1f746f35aa2691f5d4"},
};

/* Three-component known answers of the HMAC-SHA256 PRF-then-XOR combiners. */
static const struct {
    const char *name;
    const char *out;
} kat3[] = {
    {"HMAC-SHA256-PRF-XOR-CT", "d731c525e6b140aba0cee7e6bd5d58f2e3253aa40cc175d9f6f8a1ca67148fb1"},
    {"HMAC-SHA256-PRF-XOR-CT-OTHERS",
     "1f40ba0b62b01aee328a10246cac95d7368b626b6bf443241761a9424c7e6fe8"},
};

static const size_t ss2_parts[] = {32, 32}, ct2_parts[] = {60, 40};
static const size_t ss3_parts[] = {20, 20, 24}, ct3_parts[] = {30, 30, 40};

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[64], ss2[64], raw[256], expect[64];

/**
 * Applies a method to the known-answer input through a combiner made with
 * pqh_key_combiner_new_with_lengths().
 *
 * @param cb the method
 * @param n number of components
 * @param ss_parts length of each Ki, n entries, adding up to klen
 * @param ct_parts length of each ci, n entries, adding up to clen
 * @param k K1 || ... || Kn
 * @param c c1 || ... || cn
 * @param ds domain separator
 * @param ds_len its length
 * @param[out] out 32 bytes
 * @return 1 if the combiner was made and the derivation succeeded, 0 otherwise.
 */
static int kat_derive(const PQH_KEY_COMBINER_METHOD *cb, size_t n, const size_t *ss_parts,
                      const size_t *ct_parts, const uint8_t *k, const uint8_t *c, const uint8_t *ds,
                      size_t ds_len, uint8_t *out) {
    PQH_KEY_COMBINER *comb =
        pqh_key_combiner_new_with_lengths(cb, n, ss_parts, ct_parts, ds, ds_len);
    int ok = comb != NULL && pqh_key_combiner_derive(comb, out, k, c) == PQH_SUCCESS;

    pqh_key_combiner_free(comb);
    return ok;
}

/* Known answers of each combiner. */
static void test_kat(void) {
    uint8_t k[64], c[100], out[32];
    static const char ds[] = "pqhybrid:test:combiner";

    for (size_t i = 0; i < sizeof(k); i++) {
        k[i] = (uint8_t)(i + 1);
    }
    for (size_t i = 0; i < sizeof(c); i++) {
        c[i] = (uint8_t)(i * 7 + 3);
    }
    CHECK(PQH_KEM_combiner_count() == sizeof(kat) / sizeof(kat[0]));
    for (size_t i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
        const PQH_KEY_COMBINER_METHOD *cb = pqh_key_combiner_method_find(kat[i].name);

        CHECK(cb != NULL && strcmp(PQH_KEM_combiner_identifier(i), kat[i].name) == 0);
        if (cb == NULL) {
            continue;
        }
        CHECK(cb->out_len == 32);
        pqh_test_unhex(expect, sizeof(expect), kat[i].out);
        CHECK(kat_derive(cb, 2, ss2_parts, ct2_parts, k, c, (const uint8_t *)ds, sizeof(ds) - 1,
                         out));
        CHECK(memcmp(out, expect, 32) == 0);
    }
    for (size_t i = 0; i < sizeof(kat3) / sizeof(kat3[0]); i++) {
        const PQH_KEY_COMBINER_METHOD *cb = pqh_key_combiner_method_find(kat3[i].name);

        CHECK(cb != NULL);
        if (cb == NULL) {
            continue;
        }
        pqh_test_unhex(expect, sizeof(expect), kat3[i].out);
        CHECK(kat_derive(cb, 3, ss3_parts, ct3_parts, k, c, (const uint8_t *)ds, sizeof(ds) - 1,
                         out));
        CHECK(memcmp(out, expect, 32) == 0);
    }
    {
        static uint8_t long_ds[40000];
        const PQH_KEY_COMBINER_METHOD *cb = pqh_key_combiner_method_find("HKDF-SHA256-CT");

        for (size_t i = 0; i < sizeof(long_ds); i++) {
            long_ds[i] = (uint8_t)(i * 13 + 5);
        }
        pqh_test_unhex(expect, sizeof(expect),
                       "34d0125d8159dcc6104e9db58f2bd3c7f214eb216b0c5eed360cdd5999d58350");
        CHECK(cb != NULL && cb->max_domain_sep_len >= sizeof(long_ds));
        CHECK(cb != NULL &&
              kat_derive(cb, 2, ss2_parts, ct2_parts, k, c, long_ds, sizeof(long_ds), out) &&
              memcmp(out, expect, 32) == 0);
    }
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
    {
        /* lengths given directly: no component, or more than a layout can have */
        static const size_t parts[PQH_LAYOUT_MAX_PARTS + 1] = {0};
        const PQH_KEY_COMBINER_METHOD *cb = pqh_key_combiner_method_find("SHA3-256-CT");

        CHECK(pqh_key_combiner_new_with_lengths(cb, 0, parts, parts, NULL, 0) == NULL);
        CHECK(pqh_key_combiner_new_with_lengths(cb, PQH_LAYOUT_MAX_PARTS + 1, parts, parts, NULL,
                                                0) == NULL);
    }
}

int main(void) {
    int tested = 0;

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_kat();
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        PQH_KEM *kem = PQH_KEM_new(PQH_KEM_alg_identifier(i));
        if (kem != NULL && kem->raw_shared_secret) {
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
