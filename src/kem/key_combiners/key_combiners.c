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

#include <string.h>

#include "key_combiners.h"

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

static const PQH_KEY_COMBINER sha3_256 = {"SHA3-256-CT", OUT_LEN, (size_t)-1, sha3_256_ct};
static const PQH_KEY_COMBINER hkdf_sha256 = {"HKDF-SHA256-CT", OUT_LEN, (size_t)-1, hkdf_sha256_ct};
static const PQH_KEY_COMBINER kmac256 = {"KMAC256-CT", OUT_LEN, PQH_KMAC_MAX_CUSTOM_LEN,
                                         kmac256_ct};

const PQH_KEY_COMBINER *const pqh_key_combiners[] = {&sha3_256, &hkdf_sha256, &kmac256, NULL};
const size_t pqh_key_combiner_count = 3;

/* Lookup by name (header). */
const PQH_KEY_COMBINER *pqh_key_combiner_find(const char *name) {
    if (name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pqh_key_combiner_count; i++) {
        if (strcmp(pqh_key_combiners[i]->name, name) == 0) {
            return pqh_key_combiners[i];
        }
    }
    return NULL;
}
