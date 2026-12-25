/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners; see key_combiners.h. The exact encodings are pqhybrid's instantiations of
 * SP 800-227's guidance and of the core functions of Giacon, Heuer and Poettering (GHP18,
 * eprint 2018/024) (docs/DESIGN.md, section 6.4), not a published specification. With
 * c = c1 || ... || cn:
 *
 *   SHA3-256-CT       SHA3-256(K1 || ... || Kn || c || domain_sep)
 *   HKDF-SHA256-CT    HKDF-Expand(HKDF-Extract(salt = empty, K1 || ... || Kn),
 *                                 info = c || domain_sep, 32)
 *   KMAC256-CT        KMAC256(key = K1 || ... || Kn, data = c, L = 256, S = domain_sep)
 *   KMAC256-PRF-XOR-CT
 *                     KMAC256(key = K1, data = c, L = 256, S = domain_sep) xor ...
 *                     xor KMAC256(key = Kn, data = c, L = 256, S = domain_sep)
 *   HMAC-SHA256-PRF-XOR-CT
 *                     HMAC-SHA256(K1, c || domain_sep) xor ... xor HMAC-SHA256(Kn, c || domain_sep)
 *   HMAC-SHA256-PRF-XOR-CT-OTHERS
 *                     the same, without ci in the input of the i-th HMAC:
 *                     HMAC-SHA256(Ki, c1 || ... || c(i-1) || c(i+1) || ... || cn || domain_sep)
 *
 * Component lengths are fixed per algorithm, so the concatenations are unambiguous. */

#include <stdlib.h>
#include <string.h>

#include "key_combiners.h"

#include "../kem_layout.h"
#include "common/log.h"

#include "common/symmetric/symmetric.h"

#define OUT_LEN 32

/* HKDF-SHA256-CT computes HKDF-Expand as one HMAC block. */
_Static_assert(OUT_LEN == 32, "HKDF-SHA256-CT: the output must be one SHA-256 block");

/**
 * SHA3-256-CT.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split unused
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS sha3_256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                              const uint8_t *ct, size_t ct_len, const PQH_KEY_COMBINER_SPLIT *split,
                              const uint8_t *domain_sep, size_t domain_sep_len) {
    pqh_sha3_ctx ctx;
    PQH_STATUS ret = pqh_sha3_256_init(&ctx);

    (void)split;
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, raw_ss, raw_ss_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ct, ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, domain_sep, domain_sep_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_final(&ctx, out);
    }
    pqh_sha3_release(&ctx);
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * HKDF-SHA256-CT. The output is one SHA-256 block, so HKDF-Expand is the single HMAC
 * T(1) = HMAC-SHA256(PRK, info || 0x01) (RFC 5869, section 2.3), computed incrementally over the
 * ciphertext, the domain separator and the counter byte without assembling info.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split unused
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hkdf_sha256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                                 const uint8_t *ct, size_t ct_len,
                                 const PQH_KEY_COMBINER_SPLIT *split, const uint8_t *domain_sep,
                                 size_t domain_sep_len) {
    static const uint8_t counter = 0x01;
    uint8_t prk[32];
    pqh_hmac_ctx ctx = {NULL, 0};
    PQH_STATUS ret = pqh_hkdf_extract(PQH_HASH_SHA256, NULL, 0, raw_ss, raw_ss_len, prk);

    (void)split;
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_init(&ctx, PQH_HASH_SHA256, prk, sizeof(prk));
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_update(&ctx, ct, ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_update(&ctx, domain_sep, domain_sep_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_update(&ctx, &counter, 1);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_final(&ctx, out);
    }
    pqh_hmac_release(&ctx);
    PQH_MEM_cleanse(prk, sizeof(prk));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * KMAC256-CT.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn, 4 to 512 bytes
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split unused
 * @param domain_sep customisation string
 * @param domain_sep_len its length, at most PQH_KMAC_MAX_CUSTOM_LEN
 * @return PQH_SUCCESS, or PQH_ERROR if KMAC fails.
 */
static PQH_STATUS kmac256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                             const uint8_t *ct, size_t ct_len, const PQH_KEY_COMBINER_SPLIT *split,
                             const uint8_t *domain_sep, size_t domain_sep_len) {
    (void)split;
    return pqh_kmac(PQH_KMAC_256, raw_ss, raw_ss_len, ct, ct_len, domain_sep, domain_sep_len, out,
                    OUT_LEN) == PQH_SUCCESS
               ? PQH_SUCCESS
               : PQH_ERROR;
}

/**
 * Exclusive-or of a 32-byte block into out.
 *
 * @param[in,out] out 32 bytes
 * @param block 32 bytes
 */
static void xor_block(uint8_t *out, const uint8_t *block) {
    for (size_t i = 0; i < OUT_LEN; i++) {
        out[i] ^= block[i];
    }
}

/**
 * KMAC256-PRF-XOR-CT: GHP18's PRF-then-XOR core function with KMAC256 as the PRF of every
 * component, each keyed with its own secret and given the whole ciphertext.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn, each Ki PQH_KMAC_MIN_KEY_LEN to PQH_KMAC_MAX_KEY_LEN bytes
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split the lengths of the Ki
 * @param domain_sep customisation string
 * @param domain_sep_len its length, at most PQH_KMAC_MAX_CUSTOM_LEN
 * @return PQH_SUCCESS, or PQH_ERROR if KMAC fails.
 */
static PQH_STATUS kmac256_prf_xor_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                                     const uint8_t *ct, size_t ct_len,
                                     const PQH_KEY_COMBINER_SPLIT *split, const uint8_t *domain_sep,
                                     size_t domain_sep_len) {
    uint8_t block[OUT_LEN];
    const uint8_t *k = raw_ss;
    PQH_STATUS ret = PQH_SUCCESS;

    (void)raw_ss_len;
    memset(out, 0, OUT_LEN);
    for (size_t i = 0; i < split->n && ret == PQH_SUCCESS; i++) {
        ret = pqh_kmac(PQH_KMAC_256, k, split->ss_len[i], ct, ct_len, domain_sep, domain_sep_len,
                       block, OUT_LEN);
        xor_block(out, block);
        k += split->ss_len[i];
    }
    PQH_MEM_cleanse(block, sizeof(block));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * The PRF-then-XOR core functions with HMAC-SHA256: the exclusive-or over the components of
 * HMAC-SHA256(Ki, ciphertext || domain_sep), where the ciphertext is c1 || ... || cn, or the same
 * without ci (GHP18's improved PRF-then-XOR). Each HMAC is computed incrementally over the
 * ciphertext's parts.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @param split the lengths of the Ki and ci
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @param skip_own 1 to leave ci out of the i-th HMAC's input; 0 to give it the whole ciphertext
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor(uint8_t *out, const uint8_t *raw_ss, const uint8_t *ct,
                                      const PQH_KEY_COMBINER_SPLIT *split,
                                      const uint8_t *domain_sep, size_t domain_sep_len,
                                      int skip_own) {
    uint8_t block[OUT_LEN];
    const uint8_t *k = raw_ss;
    PQH_STATUS ret = PQH_SUCCESS;

    memset(out, 0, OUT_LEN);
    for (size_t i = 0; i < split->n && ret == PQH_SUCCESS; i++) {
        pqh_hmac_ctx ctx = {NULL, 0};
        const uint8_t *c = ct;

        ret = pqh_hmac_init(&ctx, PQH_HASH_SHA256, k, split->ss_len[i]);
        for (size_t j = 0; j < split->n && ret == PQH_SUCCESS; j++) {
            if (!(skip_own && j == i)) {
                ret = pqh_hmac_update(&ctx, c, split->ct_len[j]);
            }
            c += split->ct_len[j];
        }
        if (ret == PQH_SUCCESS) {
            ret = pqh_hmac_update(&ctx, domain_sep, domain_sep_len);
        }
        if (ret == PQH_SUCCESS) {
            ret = pqh_hmac_final(&ctx, block);
        }
        pqh_hmac_release(&ctx);
        xor_block(out, block);
        k += split->ss_len[i];
    }
    PQH_MEM_cleanse(block, sizeof(block));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * HMAC-SHA256-PRF-XOR-CT: GHP18's PRF-then-XOR core function with HMAC-SHA256.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split the lengths of the Ki and ci
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                                         const uint8_t *ct, size_t ct_len,
                                         const PQH_KEY_COMBINER_SPLIT *split,
                                         const uint8_t *domain_sep, size_t domain_sep_len) {
    (void)raw_ss_len;
    (void)ct_len;
    return hmac_sha256_prf_xor(out, raw_ss, ct, split, domain_sep, domain_sep_len, 0);
}

/**
 * HMAC-SHA256-PRF-XOR-CT-OTHERS: GHP18's improved PRF-then-XOR core function with HMAC-SHA256,
 * where the i-th HMAC takes the ciphertexts of the other components.
 *
 * @param[out] out 32 bytes
 * @param raw_ss K1 || ... || Kn
 * @param raw_ss_len its length
 * @param ct c1 || ... || cn
 * @param ct_len its length
 * @param split the lengths of the Ki and ci
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor_ct_others(uint8_t *out, const uint8_t *raw_ss,
                                                size_t raw_ss_len, const uint8_t *ct, size_t ct_len,
                                                const PQH_KEY_COMBINER_SPLIT *split,
                                                const uint8_t *domain_sep, size_t domain_sep_len) {
    (void)raw_ss_len;
    (void)ct_len;
    return hmac_sha256_prf_xor(out, raw_ss, ct, split, domain_sep, domain_sep_len, 1);
}

static const PQH_KEY_COMBINER_METHOD sha3_256 = {"SHA3-256-CT", OUT_LEN, (size_t)-1, sha3_256_ct};
static const PQH_KEY_COMBINER_METHOD hkdf_sha256 = {"HKDF-SHA256-CT", OUT_LEN, (size_t)-1,
                                                    hkdf_sha256_ct};
static const PQH_KEY_COMBINER_METHOD kmac256 = {"KMAC256-CT", OUT_LEN, PQH_KMAC_MAX_CUSTOM_LEN,
                                                kmac256_ct};
static const PQH_KEY_COMBINER_METHOD kmac256_prf_xor = {
    "KMAC256-PRF-XOR-CT", OUT_LEN, PQH_KMAC_MAX_CUSTOM_LEN, kmac256_prf_xor_ct};
static const PQH_KEY_COMBINER_METHOD hmac_sha256_prf_xor_m = {"HMAC-SHA256-PRF-XOR-CT", OUT_LEN,
                                                              (size_t)-1, hmac_sha256_prf_xor_ct};
static const PQH_KEY_COMBINER_METHOD hmac_sha256_prf_xor_others = {
    "HMAC-SHA256-PRF-XOR-CT-OTHERS", OUT_LEN, (size_t)-1, hmac_sha256_prf_xor_ct_others};

const PQH_KEY_COMBINER_METHOD *const pqh_key_combiner_methods[] = {&sha3_256,
                                                                   &hkdf_sha256,
                                                                   &kmac256,
                                                                   &kmac256_prf_xor,
                                                                   &hmac_sha256_prf_xor_m,
                                                                   &hmac_sha256_prf_xor_others,
                                                                   NULL};
const size_t pqh_key_combiner_method_count = 6;

/* Lookup by name (header). */
const PQH_KEY_COMBINER_METHOD *pqh_key_combiner_method_find(const char *name) {
    if (name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pqh_key_combiner_method_count; i++) {
        if (strcmp(pqh_key_combiner_methods[i]->name, name) == 0) {
            return pqh_key_combiner_methods[i];
        }
    }
    return NULL;
}

/**
 * The component lengths of an algorithm, from its secret and ciphertext layouts.
 *
 * @param alg_name the algorithm's name
 * @param raw_ss_len length of its raw secret
 * @param[out] split the lengths
 * @return PQH_SUCCESS; PQH_ERROR (logged) if the algorithm has no layouts, or they do not give
 *         one fixed-length part per component, the same components in both, adding up to
 *         raw_ss_len.
 */
static PQH_STATUS split_of(const char *alg_name, size_t raw_ss_len, PQH_KEY_COMBINER_SPLIT *split) {
    PQH_KEM_LAYOUT ss, ct;
    size_t total = 0;

    if (pqh_kem_layout(alg_name, PQH_KEM_VALUE_SS, &ss) != PQH_SUCCESS ||
        pqh_kem_layout(alg_name, PQH_KEM_VALUE_CT, &ct) != PQH_SUCCESS || ss.count != ct.count ||
        ss.count == 0) {
        pqh_log_error("kem", "%s: no component layout for a key combiner", alg_name);
        return PQH_ERROR;
    }
    split->n = ss.count;
    for (size_t i = 0; i < ss.count; i++) {
        if (ss.part[i].component != ct.part[i].component ||
            ss.part[i].component == PQH_KEM_LAYOUT_WHOLE ||
            ss.part[i].min_length != ss.part[i].length ||
            ct.part[i].min_length != ct.part[i].length) {
            pqh_log_error("kem", "%s: its layouts give no per-component split", alg_name);
            return PQH_ERROR;
        }
        split->ss_len[i] = ss.part[i].length;
        split->ct_len[i] = ct.part[i].length;
        total += ss.part[i].length;
    }
    if (total != raw_ss_len) {
        pqh_log_error("kem", "%s: its secret layout does not add up to the raw secret", alg_name);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Combiner with a copy of the domain separator, or the default one (header). */
PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method, const char *alg_name,
                                       size_t raw_ss_len, const uint8_t *domain_sep,
                                       size_t domain_sep_len) {
    static const char prefix[] = "pqhybrid:";
    size_t prefix_len = sizeof(prefix) - 1, alg_len = strlen(alg_name);
    size_t name_len = strlen(method->name);
    size_t len = domain_sep != NULL ? domain_sep_len : prefix_len + alg_len + 1 + name_len;
    PQH_KEY_COMBINER_SPLIT split;
    PQH_KEY_COMBINER *c;

    if (split_of(alg_name, raw_ss_len, &split) != PQH_SUCCESS) {
        return NULL;
    }
    if (len > method->max_domain_sep_len) {
        pqh_log_warn("kem", "%s: domain separator longer than %zu bytes", method->name,
                     method->max_domain_sep_len);
        return NULL;
    }
    c = malloc(sizeof(*c) + len);
    if (c == NULL) {
        pqh_log_error("kem", "%s: out of memory", alg_name);
        return NULL;
    }
    c->method = method;
    c->raw_ss_len = raw_ss_len;
    c->split = split;
    c->domain_sep_len = len;
    if (domain_sep != NULL) {
        if (len > 0) {
            memcpy(c->domain_sep, domain_sep, len);
        }
    } else {
        memcpy(c->domain_sep, prefix, prefix_len);
        memcpy(c->domain_sep + prefix_len, alg_name, alg_len);
        c->domain_sep[prefix_len + alg_len] = ':';
        memcpy(c->domain_sep + prefix_len + alg_len + 1, method->name, name_len);
    }
    return c;
}

/* Frees a combiner (header). */
void pqh_key_combiner_free(PQH_KEY_COMBINER *combiner) {
    free(combiner);
}

/* Derivation with the combiner's parameters (header). */
PQH_STATUS pqh_key_combiner_derive(const PQH_KEY_COMBINER *combiner, uint8_t *out,
                                   const uint8_t *raw_ss, const uint8_t *ct, size_t ct_len) {
    const PQH_KEY_COMBINER_METHOD *m = combiner->method;
    PQH_STATUS ret = m->derive(out, raw_ss, combiner->raw_ss_len, ct, ct_len, &combiner->split,
                               combiner->domain_sep, combiner->domain_sep_len);

    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(out, m->out_len);
    }
    return ret;
}
