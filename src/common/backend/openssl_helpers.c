/* SPDX-License-Identifier: Apache-2.0 */

#include "openssl_helpers.h"

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include "../log.h"

/* --- library context and prefetched objects --------------------------------------------- */

/* Written only by PQH_init() and PQH_destroy(), under the initialisation lock; read by
 * operations, which callers may run only between the two (docs/DESIGN.md, section 5.1). */
static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *default_provider = NULL;
static EVP_MD *mds[PQH_OSSL_MD__COUNT];
static EVP_MAC *macs[PQH_OSSL_MAC__COUNT];
static EVP_KDF *hkdf = NULL;
#if defined(PQH_BUILD_PQ_OPENSSL)
static EVP_SIGNATURE *sigs[PQH_OSSL_SIG__COUNT];

static const char *const sig_names[PQH_OSSL_SIG__COUNT] = {
    [PQH_OSSL_SIG_ML_DSA_44] = "ML-DSA-44",
    [PQH_OSSL_SIG_ML_DSA_65] = "ML-DSA-65",
    [PQH_OSSL_SIG_ML_DSA_87] = "ML-DSA-87",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_128S] = "SLH-DSA-SHA2-128s",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_128F] = "SLH-DSA-SHA2-128f",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_192S] = "SLH-DSA-SHA2-192s",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_192F] = "SLH-DSA-SHA2-192f",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_256S] = "SLH-DSA-SHA2-256s",
    [PQH_OSSL_SIG_SLH_DSA_SHA2_256F] = "SLH-DSA-SHA2-256f",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_128S] = "SLH-DSA-SHAKE-128s",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_128F] = "SLH-DSA-SHAKE-128f",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_192S] = "SLH-DSA-SHAKE-192s",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_192F] = "SLH-DSA-SHAKE-192f",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_256S] = "SLH-DSA-SHAKE-256s",
    [PQH_OSSL_SIG_SLH_DSA_SHAKE_256F] = "SLH-DSA-SHAKE-256f",
};
#endif

static const char *const md_names[PQH_OSSL_MD__COUNT] = {
    [PQH_OSSL_MD_SHA256] = "SHA2-256",    [PQH_OSSL_MD_SHA384] = "SHA2-384",
    [PQH_OSSL_MD_SHA512] = "SHA2-512",    [PQH_OSSL_MD_SHA3_256] = "SHA3-256",
    [PQH_OSSL_MD_SHA3_384] = "SHA3-384",  [PQH_OSSL_MD_SHA3_512] = "SHA3-512",
    [PQH_OSSL_MD_SHAKE128] = "SHAKE-128", [PQH_OSSL_MD_SHAKE256] = "SHAKE-256",
};

static const char *const mac_names[PQH_OSSL_MAC__COUNT] = {
    [PQH_OSSL_MAC_HMAC] = "HMAC",
    [PQH_OSSL_MAC_KMAC128] = "KMAC-128",
    [PQH_OSSL_MAC_KMAC256] = "KMAC-256",
};

/* Checks the run-time version, creates the library context, loads the default provider into it
 * and fetches every digest, MAC and KDF the backend uses. On failure, everything created is
 * freed again. */
PQH_STATUS pqh_openssl_init(void) {
    if (libctx != NULL) { /* already initialised: PQH_init() never gets here twice */
        return PQH_SUCCESS;
    }
    /* The library loaded may differ from the headers built against (a shared libcrypto). */
    if (OpenSSL_version_num() < (unsigned long)PQH_OPENSSL_MIN_VERSION_NUMBER) {
        pqh_log_error("backend/openssl", "OpenSSL %s loaded; %s or later is required",
                      OpenSSL_version(OPENSSL_VERSION_STRING), PQH_OPENSSL_MIN_VERSION_TEXT);
        return PQH_ERROR;
    }
    pqh_openssl_err_mark();
    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        return PQH_OPENSSL_FAIL("OSSL_LIB_CTX_new");
    }
    default_provider = OSSL_PROVIDER_load(libctx, "default");
    if (default_provider == NULL) {
        pqh_openssl_cleanup();
        return PQH_OPENSSL_FAIL("loading the default provider");
    }
    for (int i = 0; i < PQH_OSSL_MD__COUNT; i++) {
        mds[i] = EVP_MD_fetch(libctx, md_names[i], NULL);
        if (mds[i] == NULL) {
            pqh_openssl_cleanup();
            return PQH_OPENSSL_FAIL("fetching a digest");
        }
    }
    for (int i = 0; i < PQH_OSSL_MAC__COUNT; i++) {
        macs[i] = EVP_MAC_fetch(libctx, mac_names[i], NULL);
        if (macs[i] == NULL) {
            pqh_openssl_cleanup();
            return PQH_OPENSSL_FAIL("fetching a MAC");
        }
    }
    hkdf = EVP_KDF_fetch(libctx, "HKDF", NULL);
    if (hkdf == NULL) {
        pqh_openssl_cleanup();
        return PQH_OPENSSL_FAIL("fetching HKDF");
    }
#if defined(PQH_BUILD_PQ_OPENSSL)
    for (int i = 0; i < PQH_OSSL_SIG__COUNT; i++) {
        sigs[i] = EVP_SIGNATURE_fetch(libctx, sig_names[i], NULL);
        if (sigs[i] == NULL) {
            pqh_openssl_cleanup();
            return PQH_OPENSSL_FAIL("fetching a signature algorithm");
        }
    }
#endif
    pqh_openssl_err_pop();
    pqh_log_info("backend/openssl", "OpenSSL %s, own library context",
                 OpenSSL_version(OPENSSL_VERSION_STRING));
    return PQH_SUCCESS;
}

/* Frees the fetched objects, unloads the provider and frees the context, in reverse order of
 * creation; each pointer is reset, so a second call does nothing. */
void pqh_openssl_cleanup(void) {
#if defined(PQH_BUILD_PQ_OPENSSL)
    for (int i = 0; i < PQH_OSSL_SIG__COUNT; i++) {
        EVP_SIGNATURE_free(sigs[i]);
        sigs[i] = NULL;
    }
#endif
    EVP_KDF_free(hkdf);
    hkdf = NULL;
    for (int i = 0; i < PQH_OSSL_MAC__COUNT; i++) {
        EVP_MAC_free(macs[i]);
        macs[i] = NULL;
    }
    for (int i = 0; i < PQH_OSSL_MD__COUNT; i++) {
        EVP_MD_free(mds[i]);
        mds[i] = NULL;
    }
    if (default_provider != NULL) {
        OSSL_PROVIDER_unload(default_provider);
        default_provider = NULL;
    }
    OSSL_LIB_CTX_free(libctx);
    libctx = NULL;
}

/* pqhybrid's library context, or NULL outside PQH_init() .. PQH_destroy(). */
OSSL_LIB_CTX *pqh_openssl_libctx(void) {
    return libctx;
}

/* Prefetched digest md, or NULL when not initialised. */
const EVP_MD *pqh_openssl_md(PQH_OSSL_MD md) {
    return mds[md];
}

/* Prefetched MAC mac, or NULL when not initialised. */
EVP_MAC *pqh_openssl_mac(PQH_OSSL_MAC mac) {
    return macs[mac];
}

#if defined(PQH_BUILD_PQ_OPENSSL)
/* Prefetched signature algorithm sig, or NULL when not initialised. */
EVP_SIGNATURE *pqh_openssl_signature(PQH_OSSL_SIG sig) {
    return sigs[sig];
}
#endif

/* Prefetched HKDF, or NULL when not initialised. */
EVP_KDF *pqh_openssl_hkdf(void) {
    return hkdf;
}

/* OpenSSL name of digest md; valid whether or not the library is initialised. */
const char *pqh_openssl_md_name(PQH_OSSL_MD md) {
    return md_names[md];
}

/* --- errors -------------------------------------------------------------------------------- */

#if defined(PQH_LOGGING)

/**
 * Logs a failed step with the most recent OpenSSL error recorded since the mark (with error
 * marks) or in the queue (without). Only the error's library, reason and location are logged,
 * never OpenSSL's optional data string, whose content is not controlled.
 *
 * @param level level of the record (ERROR for failures, DEBUG for rejected input)
 * @param function name of the failing function
 * @param what fixed text naming the failed step
 */
static void log_last_error(PQH_LOG_LEVEL level, const char *function, const char *what) {
    char text[200];
    unsigned long e;

    if (!pqh_log_enabled(level)) {
        return;
    }
    /* Only the library, reason and source location of the error: OpenSSL's optional data
     * string is not logged, as its content is not controlled. */
#if defined(PQH_OPENSSL_ERROR_MARKS)
    e = ERR_count_to_mark() > 0 ? ERR_peek_last_error() : 0;
#else
    e = ERR_peek_last_error();
#endif
    if (e == 0) {
        pqh_log_emit(level, "backend/openssl", function, "%s failed", what);
        return;
    }
    ERR_error_string_n(e, text, sizeof(text));
    pqh_log_emit(level, "backend/openssl", function, "%s failed: %s", what, text);
}
#endif

/* Logs a failure at ERROR, removes the errors since the mark; always PQH_ERROR. */
PQH_STATUS pqh_openssl_fail(const char *function, const char *what) {
#if defined(PQH_LOGGING)
    log_last_error(PQH_LOG_ERROR, function, what);
#else
    (void)function;
    (void)what;
#endif
    pqh_openssl_err_pop();
    return PQH_ERROR;
}

/* Logs rejected caller input at DEBUG, removes the errors since the mark. */
void pqh_openssl_reject(const char *function, const char *what) {
#if defined(PQH_LOGGING)
    log_last_error(PQH_LOG_DEBUG, function, what);
#else
    (void)function;
    (void)what;
#endif
    pqh_openssl_err_pop();
}

/* --- keys ---------------------------------------------------------------------------------- */

/* Orders n of the NIST curves (FIPS 186-5 / SP 800-186), big-endian. */
static const uint8_t order_p256[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

static const uint8_t order_p384[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
};

const PQH_OSSL_CURVE pqh_openssl_curve_p256 = {"P-256", NID_X9_62_prime256v1, 32, order_p256};
const PQH_OSSL_CURVE pqh_openssl_curve_p384 = {"P-384", NID_secp384r1, 48, order_p384};

/**
 * Whether 0 < d < n, in constant time in d: one pass computes the borrow of d - n and the OR of
 * d's bytes.
 *
 * @param d big-endian scalar (secret)
 * @param n big-endian group order
 * @param len length of both
 * @return 1 if d is in [1, n-1], 0 otherwise.
 */
static int scalar_in_range(const uint8_t *d, const uint8_t *n, size_t len) {
    unsigned int borrow = 0, nonzero = 0;

    for (size_t i = len; i-- > 0;) {
        unsigned int diff = (unsigned int)d[i] - (unsigned int)n[i] - borrow;
        borrow = (diff >> 8) & 1u;
        nonzero |= d[i];
    }
    /* borrow = 1 exactly when d < n */
    return (int)(borrow & (((nonzero | (0u - nonzero)) >> 8) & 1u));
}

/**
 * Copies a big-endian integer into native byte order, the representation of OSSL_PARAM
 * integers.
 *
 * @param[out] dst destination, len bytes
 * @param src big-endian integer, len bytes
 * @param len length of both
 */
static void be_to_native(uint8_t *dst, const uint8_t *src, size_t len) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[len - 1 - i];
    }
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    memcpy(dst, src, len);
#else
#error "unknown byte order"
#endif
}

/**
 * Builds an EC key on a curve from one key parameter with EVP_PKEY_fromdata().
 *
 * @param curve the curve, whose group name is added to the parameters
 * @param key_param the public point or the private scalar
 * @param selection EVP_PKEY_PUBLIC_KEY or EVP_PKEY_KEYPAIR
 * @return The key (freed by the caller), or NULL on failure, including a point not on the
 *         curve.
 */
static EVP_PKEY *ec_fromdata(const PQH_OSSL_CURVE *curve, OSSL_PARAM *key_param, int selection) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 (char *)(uintptr_t)curve->group, 0);
    params[1] = *key_param;
    params[2] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", NULL);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* EC public key from a SEC1 uncompressed point (header). */
EVP_PKEY *pqh_openssl_ec_public(const PQH_OSSL_CURVE *curve, const uint8_t *pk) {
    OSSL_PARAM p;

    if (pk[0] != 0x04) { /* uncompressed points only (section 7.2) */
        return NULL;
    }
    p = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(uintptr_t)pk,
                                          1 + 2 * curve->len);
    return ec_fromdata(curve, &p, EVP_PKEY_PUBLIC_KEY);
}

/* EC private key from a big-endian scalar in [1, n-1] (header). The native-order copy of the
 * scalar is cleansed. */
EVP_PKEY *pqh_openssl_ec_private(const PQH_OSSL_CURVE *curve, const uint8_t *sk) {
    uint8_t native[48];
    OSSL_PARAM p;
    EVP_PKEY *pkey;

    if (!scalar_in_range(sk, curve->order, curve->len)) {
        return NULL;
    }
    be_to_native(native, sk, curve->len);
    p = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, native, curve->len);
    pkey = ec_fromdata(curve, &p, EVP_PKEY_KEYPAIR);
    PQH_MEM_cleanse(native, sizeof(native));
    return pkey;
}

/* Computes Q = d * G (header). */
PQH_STATUS pqh_openssl_ec_public_from_private(const PQH_OSSL_CURVE *curve, const uint8_t *sk,
                                              uint8_t *pk) {
    EC_GROUP *group = NULL;
    EC_POINT *q = NULL;
    BIGNUM *d = NULL;
    BN_CTX *bn = NULL;
    size_t pk_len = 1 + 2 * curve->len;
    PQH_STATUS ret = PQH_ERROR;

    if (!scalar_in_range(sk, curve->order, curve->len)) {
        return PQH_ERROR;
    }
    group = EC_GROUP_new_by_curve_name_ex(libctx, NULL, curve->nid);
    bn = BN_CTX_secure_new_ex(libctx);
    d = BN_secure_new();
    if (group == NULL || bn == NULL || d == NULL || BN_bin2bn(sk, (int)curve->len, d) == NULL) {
        goto end;
    }
    BN_set_flags(d, BN_FLG_CONSTTIME);
    q = EC_POINT_new(group);
    if (q == NULL || !EC_POINT_mul(group, q, d, NULL, NULL, bn) ||
        EC_POINT_point2oct(group, q, POINT_CONVERSION_UNCOMPRESSED, pk, pk_len, bn) != pk_len) {
        goto end;
    }
    ret = PQH_SUCCESS;
end:
    BN_clear_free(d);
    EC_POINT_free(q);
    BN_CTX_free(bn);
    EC_GROUP_free(group);
    return ret;
}

/* Component entry: EC key generation (header). */
PQH_STATUS pqh_openssl_ec_comp_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const PQH_OSSL_EC_COMP *ec = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_ec_keygen(ec->curve, pk, sk, NULL) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("EC key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Component entry: public key of a private scalar (header). */
PQH_STATUS pqh_openssl_ec_comp_pk_from_sk(const void *h, uint8_t *pk, const uint8_t *sk) {
    const PQH_OSSL_EC_COMP *ec = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_ec_public_from_private(ec->curve, sk, pk) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("EC public key computation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Generates an EC key pair and exports it in pqhybrid's encodings (header). */
PQH_STATUS pqh_openssl_ec_keygen(const PQH_OSSL_CURVE *curve, uint8_t *pk, uint8_t *sk,
                                 EVP_PKEY **pkey_out) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    BIGNUM *d = NULL;
    OSSL_PARAM params[2];
    size_t pk_len = 1 + 2 * curve->len, out_len = 0;
    PQH_STATUS ret = PQH_ERROR;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 (char *)(uintptr_t)curve->group, 0);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_params(ctx, params) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0) {
        goto end;
    }
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, pk_len, &out_len) <= 0 ||
        out_len != pk_len || pk[0] != 0x04) {
        goto end;
    }
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d) <= 0 ||
        BN_bn2binpad(d, sk, (int)curve->len) != (int)curve->len) {
        goto end;
    }
    ret = PQH_SUCCESS;
end:
    BN_clear_free(d);
    EVP_PKEY_CTX_free(ctx);
    if (ret == PQH_SUCCESS && pkey_out != NULL) {
        *pkey_out = pkey;
    } else {
        EVP_PKEY_free(pkey);
    }
    return ret;
}

/* Generates a raw-key pair (X25519, X448, Ed25519) and exports both keys (header). */
PQH_STATUS pqh_openssl_raw_keygen(const char *type, size_t len, uint8_t *pk, uint8_t *sk,
                                  EVP_PKEY **pkey_out) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    size_t pk_len = len, sk_len = len;
    PQH_STATUS ret = PQH_ERROR;

    ctx = EVP_PKEY_CTX_new_from_name(libctx, type, NULL);
    if (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_generate(ctx, &pkey) > 0 &&
        EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) > 0 && pk_len == len &&
        EVP_PKEY_get_raw_private_key(pkey, sk, &sk_len) > 0 && sk_len == len) {
        ret = PQH_SUCCESS;
    }
    EVP_PKEY_CTX_free(ctx);
    if (ret == PQH_SUCCESS && pkey_out != NULL) {
        *pkey_out = pkey;
    } else {
        EVP_PKEY_free(pkey);
    }
    return ret;
}

/* Raw-key private key from its bytes, optionally exporting the public key (header). */
EVP_PKEY *pqh_openssl_raw_private(const char *type, size_t len, const uint8_t *sk, uint8_t *pk) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(libctx, type, NULL, sk, len);
    size_t pk_len = len;

    if (pkey != NULL && pk != NULL &&
        (EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) <= 0 || pk_len != len)) {
        EVP_PKEY_free(pkey);
        return NULL;
    }
    return pkey;
}

/* Raw-key public key from its bytes (header). */
EVP_PKEY *pqh_openssl_raw_public(const char *type, size_t len, const uint8_t *pk) {
    return EVP_PKEY_new_raw_public_key_ex(libctx, type, NULL, pk, len);
}

/* Generates and exports a PQ key pair (header). */
PQH_STATUS pqh_openssl_pq_keygen(const char *type, const uint8_t *seed, size_t seed_len,
                                 uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    size_t out_len = 0;
    PQH_STATUS ret = PQH_ERROR;

    /* OSSL_PKEY_PARAM_ML_KEM_SEED and OSSL_PKEY_PARAM_ML_DSA_SEED are both "seed". */
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                  (void *)(uintptr_t)seed, seed_len);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(libctx, type, NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 ||
        (seed != NULL && EVP_PKEY_CTX_set_params(ctx, params) <= 0) ||
        EVP_PKEY_generate(ctx, &pkey) <= 0) {
        goto end;
    }
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pk, pk_len, &out_len) <= 0 ||
        out_len != pk_len ||
        EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, sk, sk_len, &out_len) <=
            0 ||
        out_len != sk_len) {
        goto end;
    }
    ret = PQH_SUCCESS;
end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* Imports a PQ key from its encoding (header). */
EVP_PKEY *pqh_openssl_pq_import(const char *type, const uint8_t *key, size_t len, int is_private) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(is_private ? OSSL_PKEY_PARAM_PRIV_KEY
                                                             : OSSL_PKEY_PARAM_PUB_KEY,
                                                  (void *)(uintptr_t)key, len);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_name(libctx, type, NULL);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, is_private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                          params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* ECDH/XDH key agreement with peer validation; the output must be exactly len bytes
 * (header). */
PQH_STATUS pqh_openssl_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t *ss, size_t len) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, priv, NULL);
    size_t out_len = 0;
    PQH_STATUS ret = PQH_ERROR;

    if (ctx != NULL && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_derive_set_peer_ex(ctx, peer, 1) > 0 && EVP_PKEY_derive(ctx, NULL, &out_len) > 0 &&
        out_len == len && EVP_PKEY_derive(ctx, ss, &out_len) > 0 && out_len == len) {
        ret = PQH_SUCCESS;
    }
    EVP_PKEY_CTX_free(ctx);
    return ret;
}
