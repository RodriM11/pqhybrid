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
#include "common/names_generated.h"
#include "common/log.h"

#include "common/symmetric/symmetric.h"

#define OUT_LEN 32

/* HKDF-SHA256-CT computes HKDF-Expand as one HMAC block. */
_Static_assert(OUT_LEN == 32, "HKDF-SHA256-CT: the output must be one SHA-256 block");

/**
 * SHA3-256-CT.
 *
 * @param[out] out 32 bytes
 * @param c the combiner
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS sha3_256_ct(uint8_t *out, const PQH_KEY_COMBINER *c, const uint8_t *raw_ss,
                              const uint8_t *ct) {
    pqh_sha3_ctx ctx;
    PQH_STATUS ret = pqh_sha3_256_init(&ctx);

    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, raw_ss, c->raw_ss_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ct, c->ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, c->domain_sep, c->domain_sep_len);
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
 * @param c the combiner
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hkdf_sha256_ct(uint8_t *out, const PQH_KEY_COMBINER *c, const uint8_t *raw_ss,
                                 const uint8_t *ct) {
    static const uint8_t counter = 0x01;
    uint8_t prk[32];
    pqh_hmac_ctx ctx = {NULL, 0};
    PQH_STATUS ret = pqh_hkdf_extract(PQH_HASH_SHA256, NULL, 0, raw_ss, c->raw_ss_len, prk);

    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_init(&ctx, PQH_HASH_SHA256, prk, sizeof(prk));
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_update(&ctx, ct, c->ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_hmac_update(&ctx, c->domain_sep, c->domain_sep_len);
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
 * @param c the combiner; raw_ss_len 4 to 512 bytes, domain_sep_len at most
 *        PQH_KMAC_MAX_CUSTOM_LEN
 * @param raw_ss K1 || ... || Kn, the KMAC key
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if KMAC fails.
 */
static PQH_STATUS kmac256_ct(uint8_t *out, const PQH_KEY_COMBINER *c, const uint8_t *raw_ss,
                             const uint8_t *ct) {
    return pqh_kmac(PQH_KMAC_256, raw_ss, c->raw_ss_len, ct, c->ct_len, c->domain_sep,
                    c->domain_sep_len, out, OUT_LEN) == PQH_SUCCESS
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
 * @param c the combiner; each Ki PQH_KMAC_MIN_KEY_LEN to PQH_KMAC_MAX_KEY_LEN bytes
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if KMAC fails.
 */
static PQH_STATUS kmac256_prf_xor_ct(uint8_t *out, const PQH_KEY_COMBINER *c, const uint8_t *raw_ss,
                                     const uint8_t *ct) {
    uint8_t block[OUT_LEN];
    const uint8_t *k = raw_ss;
    PQH_STATUS ret = PQH_SUCCESS;

    memset(out, 0, OUT_LEN);
    for (size_t i = 0; i < c->n && ret == PQH_SUCCESS; i++) {
        ret = pqh_kmac(PQH_KMAC_256, k, c->ss_part_len[i], ct, c->ct_len, c->domain_sep,
                       c->domain_sep_len, block, OUT_LEN);
        xor_block(out, block);
        k += c->ss_part_len[i];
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
 * @param c the combiner
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @param skip_own 1 to leave ci out of the i-th HMAC's input; 0 to give it the whole ciphertext
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor(uint8_t *out, const PQH_KEY_COMBINER *c,
                                      const uint8_t *raw_ss, const uint8_t *ct, int skip_own) {
    uint8_t block[OUT_LEN];
    const uint8_t *k = raw_ss;
    PQH_STATUS ret = PQH_SUCCESS;

    memset(out, 0, OUT_LEN);
    for (size_t i = 0; i < c->n && ret == PQH_SUCCESS; i++) {
        pqh_hmac_ctx ctx = {NULL, 0};
        const uint8_t *part = ct;

        ret = pqh_hmac_init(&ctx, PQH_HASH_SHA256, k, c->ss_part_len[i]);
        for (size_t j = 0; j < c->n && ret == PQH_SUCCESS; j++) {
            if (!(skip_own && j == i)) {
                ret = pqh_hmac_update(&ctx, part, c->ct_part_len[j]);
            }
            part += c->ct_part_len[j];
        }
        if (ret == PQH_SUCCESS) {
            ret = pqh_hmac_update(&ctx, c->domain_sep, c->domain_sep_len);
        }
        if (ret == PQH_SUCCESS) {
            ret = pqh_hmac_final(&ctx, block);
        }
        pqh_hmac_release(&ctx);
        xor_block(out, block);
        k += c->ss_part_len[i];
    }
    PQH_MEM_cleanse(block, sizeof(block));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * HMAC-SHA256-PRF-XOR-CT: GHP18's PRF-then-XOR core function with HMAC-SHA256.
 *
 * @param[out] out 32 bytes
 * @param c the combiner
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor_ct(uint8_t *out, const PQH_KEY_COMBINER *c,
                                         const uint8_t *raw_ss, const uint8_t *ct) {
    return hmac_sha256_prf_xor(out, c, raw_ss, ct, 0);
}

/**
 * HMAC-SHA256-PRF-XOR-CT-OTHERS: GHP18's improved PRF-then-XOR core function with HMAC-SHA256,
 * where the i-th HMAC takes the ciphertexts of the other components.
 *
 * @param[out] out 32 bytes
 * @param c the combiner
 * @param raw_ss K1 || ... || Kn
 * @param ct c1 || ... || cn
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hmac_sha256_prf_xor_ct_others(uint8_t *out, const PQH_KEY_COMBINER *c,
                                                const uint8_t *raw_ss, const uint8_t *ct) {
    return hmac_sha256_prf_xor(out, c, raw_ss, ct, 1);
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

/* Longest method name the default domain separator makes room for. */
#define METHOD_NAME_MAX_LEN 32

/**
 * Allocates a combiner with its component lengths and a copy of its domain separator.
 *
 * @param method the method
 * @param n number of components, 1 to PQH_LAYOUT_MAX_PARTS
 * @param ss_part_len length of each Ki, n entries
 * @param ct_part_len length of each ci, n entries
 * @param domain_sep domain separator, copied; may be NULL when domain_sep_len is 0
 * @param domain_sep_len its length
 * @return The combiner, to be freed with pqh_key_combiner_free(); NULL if the domain separator is
 *         longer than the method accepts or memory is exhausted (both logged).
 */
static PQH_KEY_COMBINER *combiner_alloc(const PQH_KEY_COMBINER_METHOD *method, size_t n,
                                        const size_t *ss_part_len, const size_t *ct_part_len,
                                        const uint8_t *domain_sep, size_t domain_sep_len) {
    PQH_KEY_COMBINER *c;

    if (domain_sep_len > method->max_domain_sep_len) {
        pqh_log_warn("kem", "%s: domain separator longer than %zu bytes", method->name,
                     method->max_domain_sep_len);
        return NULL;
    }
    /* domain_sep is the struct's last member, a flexible array: its bytes follow the struct */
    c = malloc(sizeof(*c) + domain_sep_len);
    if (c == NULL) {
        pqh_log_error("kem", "%s: out of memory", method->name);
        return NULL;
    }
    c->method = method;
    c->n = n;
    c->raw_ss_len = 0;
    c->ct_len = 0;
    for (size_t i = 0; i < n; i++) {
        c->ss_part_len[i] = ss_part_len[i];
        c->ct_part_len[i] = ct_part_len[i];
        c->raw_ss_len += ss_part_len[i];
        c->ct_len += ct_part_len[i];
    }
    c->domain_sep_len = domain_sep_len;
    if (domain_sep_len > 0) {
        memcpy(c->domain_sep, domain_sep, domain_sep_len);
    }
    return c;
}

/* Combiner of an algorithm: lengths from its layouts; the given or the default domain separator
 * (header). */
PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method, const char *alg_name,
                                       size_t raw_ss_len, const uint8_t *domain_sep,
                                       size_t domain_sep_len) {
    static const char prefix[] = "pqhybrid:";
    uint8_t def[sizeof(prefix) - 1 + PQH_ALG_NAME_MAX_LEN + 1 + METHOD_NAME_MAX_LEN];
    size_t ss_part_len[PQH_LAYOUT_MAX_PARTS], ct_part_len[PQH_LAYOUT_MAX_PARTS];
    size_t total = 0;
    PQH_KEM_LAYOUT ss, ct;

    if (pqh_kem_layout(alg_name, PQH_KEM_VALUE_SS, &ss) != PQH_SUCCESS ||
        pqh_kem_layout(alg_name, PQH_KEM_VALUE_CT, &ct) != PQH_SUCCESS || ss.count != ct.count ||
        ss.count == 0) {
        pqh_log_error("kem", "%s: no component layout for a key combiner", alg_name);
        return NULL;
    }
    for (size_t i = 0; i < ss.count; i++) {
        if (ss.part[i].component != ct.part[i].component ||
            ss.part[i].component == PQH_KEM_LAYOUT_WHOLE ||
            ss.part[i].min_length != ss.part[i].length ||
            ct.part[i].min_length != ct.part[i].length) {
            pqh_log_error("kem", "%s: its layouts give no per-component split", alg_name);
            return NULL;
        }
        ss_part_len[i] = ss.part[i].length;
        ct_part_len[i] = ct.part[i].length;
        total += ss.part[i].length;
    }
    if (total != raw_ss_len) {
        pqh_log_error("kem", "%s: its secret layout does not add up to the raw secret", alg_name);
        return NULL;
    }
    if (domain_sep == NULL) {
        /* the default, "pqhybrid:" || alg_name || ":" || method name */
        size_t prefix_len = sizeof(prefix) - 1, alg_len = strlen(alg_name);
        size_t name_len = strlen(method->name);

        if (alg_len > PQH_ALG_NAME_MAX_LEN || name_len > METHOD_NAME_MAX_LEN) {
            pqh_log_error("kem", "%s: name too long for the default domain separator", alg_name);
            return NULL;
        }
        memcpy(def, prefix, prefix_len);
        memcpy(def + prefix_len, alg_name, alg_len);
        def[prefix_len + alg_len] = ':';
        memcpy(def + prefix_len + alg_len + 1, method->name, name_len);
        domain_sep = def;
        domain_sep_len = prefix_len + alg_len + 1 + name_len;
    }
    return combiner_alloc(method, ss.count, ss_part_len, ct_part_len, domain_sep, domain_sep_len);
}

/* Frees a combiner (header). */
void pqh_key_combiner_free(PQH_KEY_COMBINER *combiner) {
    free(combiner);
}

/* Derivation with the combiner's parameters (header). */
PQH_STATUS pqh_key_combiner_derive(const PQH_KEY_COMBINER *combiner, uint8_t *out,
                                   const uint8_t *raw_ss, const uint8_t *ct) {
    const PQH_KEY_COMBINER_METHOD *m = combiner->method;
    PQH_STATUS ret = m->derive(out, combiner, raw_ss, ct);

    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(out, m->out_len);
    }
    return ret;
}
