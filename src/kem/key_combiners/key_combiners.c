/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners; see key_combiners.h. The exact encodings are pqhybrid's instantiation of
 * SP 800-227's guidance (docs/DESIGN.md, section 6.4), not a published specification:
 *
 *   SHA3-256-CT     SHA3-256(K1 || ... || Kn || c1 || ... || cn || domain_sep)
 *   HKDF-SHA256-CT  HKDF-Expand(HKDF-Extract(salt = empty, K1 || ... || Kn),
 *                               info = c1 || ... || cn || domain_sep, 32)
 *   KMAC256-CT      KMAC256(key = K1 || ... || Kn, data = c1 || ... || cn, L = 256,
 *                           S = domain_sep)
 *
 * Component lengths are fixed per algorithm, so the concatenations are unambiguous. */

#include <stdlib.h>
#include <string.h>

#include "key_combiners.h"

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
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS sha3_256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                              const uint8_t *ct, size_t ct_len, const uint8_t *domain_sep,
                              size_t domain_sep_len) {
    pqh_sha3_ctx ctx;
    PQH_STATUS ret = pqh_sha3_256_init(&ctx);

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
 * @param domain_sep domain separator
 * @param domain_sep_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if HMAC fails.
 */
static PQH_STATUS hkdf_sha256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                                 const uint8_t *ct, size_t ct_len, const uint8_t *domain_sep,
                                 size_t domain_sep_len) {
    static const uint8_t counter = 0x01;
    uint8_t prk[32];
    pqh_hmac_ctx ctx = {NULL, 0};
    PQH_STATUS ret = pqh_hkdf_extract(PQH_HASH_SHA256, NULL, 0, raw_ss, raw_ss_len, prk);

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
 * @param domain_sep customisation string
 * @param domain_sep_len its length, at most PQH_KMAC_MAX_CUSTOM_LEN
 * @return PQH_SUCCESS, or PQH_ERROR if KMAC fails.
 */
static PQH_STATUS kmac256_ct(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                             const uint8_t *ct, size_t ct_len, const uint8_t *domain_sep,
                             size_t domain_sep_len) {
    return pqh_kmac(PQH_KMAC_256, raw_ss, raw_ss_len, ct, ct_len, domain_sep, domain_sep_len, out,
                    OUT_LEN) == PQH_SUCCESS
               ? PQH_SUCCESS
               : PQH_ERROR;
}

static const PQH_KEY_COMBINER_METHOD sha3_256 = {"SHA3-256-CT", OUT_LEN, (size_t)-1, sha3_256_ct};
static const PQH_KEY_COMBINER_METHOD hkdf_sha256 = {"HKDF-SHA256-CT", OUT_LEN, (size_t)-1,
                                                    hkdf_sha256_ct};
static const PQH_KEY_COMBINER_METHOD kmac256 = {"KMAC256-CT", OUT_LEN, PQH_KMAC_MAX_CUSTOM_LEN,
                                                kmac256_ct};

const PQH_KEY_COMBINER_METHOD *const pqh_key_combiner_methods[] = {&sha3_256, &hkdf_sha256,
                                                                   &kmac256, NULL};
const size_t pqh_key_combiner_method_count = 3;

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

/* Combiner with a copy of the domain separator, or the default one (header). */
PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method, const char *alg_name,
                                       size_t raw_ss_len, const uint8_t *domain_sep,
                                       size_t domain_sep_len) {
    static const char prefix[] = "pqhybrid:";
    size_t prefix_len = sizeof(prefix) - 1, alg_len = strlen(alg_name);
    size_t name_len = strlen(method->name);
    size_t len = domain_sep != NULL ? domain_sep_len : prefix_len + alg_len + 1 + name_len;
    PQH_KEY_COMBINER *c;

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
    PQH_STATUS ret = m->derive(out, raw_ss, combiner->raw_ss_len, ct, ct_len, combiner->domain_sep,
                               combiner->domain_sep_len);

    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(out, m->out_len);
    }
    return ret;
}
