/* SPDX-License-Identifier: Apache-2.0 */

/* HMAC and HKDF through OpenSSL's EVP_MAC and EVP_KDF, prefetched from pqhybrid's library
 * context. */

#include <openssl/core_names.h>
#include <openssl/kdf.h>

#include "../../../backend/openssl_helpers.h"
#include "../hkdf.h"

/**
 * OpenSSL digest name of a hash identifier.
 *
 * @param h a known hash identifier
 * @return A static string, e.g. "SHA2-256".
 */
static const char *md_name(PQH_HASH_ID h) {
    static const PQH_OSSL_MD map[PQH_HASH__COUNT] = {
        [PQH_HASH_SHA256] = PQH_OSSL_MD_SHA256,     [PQH_HASH_SHA384] = PQH_OSSL_MD_SHA384,
        [PQH_HASH_SHA512] = PQH_OSSL_MD_SHA512,     [PQH_HASH_SHA3_256] = PQH_OSSL_MD_SHA3_256,
        [PQH_HASH_SHA3_384] = PQH_OSSL_MD_SHA3_384, [PQH_HASH_SHA3_512] = PQH_OSSL_MD_SHA3_512,
    };
    return pqh_openssl_md_name(map[h]);
}

/* Starts an HMAC with the prefetched EVP_MAC; an empty key is passed as a valid pointer. */
PQH_STATUS pqh_hmac_init_openssl(pqh_hmac_ctx *ctx, PQH_HASH_ID h, const uint8_t *key,
                                 size_t key_len) {
    static const uint8_t empty = 0;
    EVP_MAC_CTX *mac;
    OSSL_PARAM params[2];

    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)(uintptr_t)md_name(h), 0);
    params[1] = OSSL_PARAM_construct_end();
    pqh_openssl_err_mark();
    mac = EVP_MAC_CTX_new(pqh_openssl_mac(PQH_OSSL_MAC_HMAC));
    if (mac == NULL || EVP_MAC_init(mac, key_len > 0 ? key : &empty, key_len, params) != 1) {
        EVP_MAC_CTX_free(mac);
        return PQH_OPENSSL_FAIL("HMAC initialisation");
    }
    ctx->state = mac;
    ctx->out_len = pqh_hash_len(h);
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Absorbs len bytes. */
PQH_STATUS pqh_hmac_update_openssl(pqh_hmac_ctx *ctx, const uint8_t *data, size_t len) {
    pqh_openssl_err_mark();
    if (EVP_MAC_update(ctx->state, data, len) != 1) {
        return PQH_OPENSSL_FAIL("EVP_MAC_update");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Writes the MAC and frees the context, also on failure. */
PQH_STATUS pqh_hmac_final_openssl(pqh_hmac_ctx *ctx, uint8_t *out) {
    size_t out_len = 0;
    int ok;

    pqh_openssl_err_mark();
    ok = EVP_MAC_final(ctx->state, out, &out_len, ctx->out_len) == 1 && out_len == ctx->out_len;
    pqh_hmac_release_openssl(ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("EVP_MAC_final");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Frees the context; OpenSSL's HMAC cleanses the keyed state when it is freed. */
void pqh_hmac_release_openssl(pqh_hmac_ctx *ctx) {
    EVP_MAC_CTX_free(ctx->state);
    ctx->state = NULL;
}

/**
 * One HKDF computation with the prefetched EVP_KDF, in extract-only or expand-only mode. Empty
 * inputs are passed as valid pointers; an empty salt is not passed, so OpenSSL uses the default.
 *
 * @param mode EVP_KDF_HKDF_MODE_EXTRACT_ONLY or EVP_KDF_HKDF_MODE_EXPAND_ONLY
 * @param h hash identifier
 * @param key input keying material (extract) or pseudorandom key (expand)
 * @param key_len its length
 * @param salt salt (extract only)
 * @param salt_len its length
 * @param info context information (expand only)
 * @param info_len its length
 * @param[out] out output
 * @param out_len output length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS hkdf(int mode, PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                       const uint8_t *salt, size_t salt_len, const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len) {
    static const uint8_t empty = 0;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM params[6], *p = params;
    int ok;

    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *p++ =
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)(uintptr_t)md_name(h), 0);
    *p++ = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, (void *)(uintptr_t)(key_len > 0 ? key : &empty), key_len);
    if (salt_len > 0) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(uintptr_t)salt,
                                                 salt_len);
    }
    if (info_len > 0) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)(uintptr_t)info,
                                                 info_len);
    }
    *p = OSSL_PARAM_construct_end();
    pqh_openssl_err_mark();
    ctx = EVP_KDF_CTX_new(pqh_openssl_hkdf());
    ok = ctx != NULL && EVP_KDF_derive(ctx, out, out_len, params) == 1;
    EVP_KDF_CTX_free(ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("HKDF");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* HKDF-Extract: prk of hash length. */
PQH_STATUS pqh_hkdf_extract_openssl(PQH_HASH_ID h, const uint8_t *salt, size_t salt_len,
                                    const uint8_t *ikm, size_t ikm_len, uint8_t *prk) {
    return hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, h, ikm, ikm_len, salt, salt_len, NULL, 0, prk,
                pqh_hash_len(h));
}

/* HKDF-Expand: out_len bytes (limits checked by hkdf.c). */
PQH_STATUS pqh_hkdf_expand_openssl(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                                   const uint8_t *info, size_t info_len, uint8_t *out,
                                   size_t out_len) {
    return hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, h, prk, prk_len, NULL, 0, info, info_len, out,
                out_len);
}
