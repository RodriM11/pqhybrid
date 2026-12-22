/* SPDX-License-Identifier: Apache-2.0 */

/* ML-KEM-512/768/1024 (FIPS 203) through OpenSSL >= 3.5 (docs/DESIGN.md, sections 7.2 and 7.4).
 * Keys are the FIPS 203 encapsulation key and expanded decapsulation key; the seed of
 * keypair_from_seed is d || z. OpenSSL checks the encapsulation key (modulus check) and the
 * decapsulation key (hash check) when importing them, and decapsulates an invalid ciphertext to
 * the implicit-rejection secret. Compiled when OpenSSL is the PQ backend, or for the interop
 * tests (PQH_INTEROP_PQ). */

#include <openssl/core_names.h>

#include "../../../backend/openssl_helpers.h"
#include "../../component_kem.h"

/* Compiled only for the PQ role or the interop tests, and when a component is in the build. */
#if defined(PQH_BUILD_PQ_OPENSSL) &&                                                               \
    (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_512) ||                            \
     defined(PQH_COMP_ENABLED_ML_KEM_768) || defined(PQH_COMP_ENABLED_ML_KEM_1024))

/* Parameters of one ML-KEM parameter set. */
typedef struct {
    const char *type; /* OpenSSL key type, e.g. "ML-KEM-768" */
    size_t pk_len, sk_len, ct_len;
} MLKEM;

#define MLKEM_SS_LEN   32
#define MLKEM_SEED_LEN 64

/**
 * Generates a key pair with OpenSSL's key generation.
 *
 * @param h the parameter set (MLKEM)
 * @param[out] pk encapsulation key, h->pk_len bytes
 * @param[out] sk expanded decapsulation key, h->sk_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS mlkem_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const MLKEM *k = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(k->type, NULL, 0, pk, k->pk_len, sk, k->sk_len) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Derives a key pair from a seed (FIPS 203 ML-KEM.KeyGen_internal(d, z)).
 *
 * @param h the parameter set (MLKEM)
 * @param[out] pk encapsulation key, h->pk_len bytes
 * @param[out] sk expanded decapsulation key, h->sk_len bytes
 * @param seed d || z, 64 bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS mlkem_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed) {
    const MLKEM *k = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_pq_keygen(k->type, seed, MLKEM_SEED_LEN, pk, k->pk_len, sk, k->sk_len) !=
        PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation from a seed");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Encapsulates to an encapsulation key.
 *
 * @param h the parameter set (MLKEM)
 * @param[out] ct ciphertext, h->ct_len bytes
 * @param[out] ss shared secret, 32 bytes
 * @param pk encapsulation key, h->pk_len bytes; rejected if it fails the modulus check
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid pk or an OpenSSL failure.
 */
static PQH_STATUS mlkem_encaps(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const MLKEM *k = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *ctx;
    size_t ct_len = k->ct_len, ss_len = MLKEM_SS_LEN;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(k->type, pk, k->pk_len, 0);
    if (key == NULL) {
        PQH_OPENSSL_REJECT("encapsulation key import");
        return PQH_ERROR;
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(pqh_openssl_libctx(), key, NULL);
    ok = ctx != NULL && EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
         EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) > 0 && ct_len == k->ct_len &&
         ss_len == MLKEM_SS_LEN;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok) {
        return PQH_OPENSSL_FAIL("encapsulation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Decapsulates a ciphertext; an invalid ciphertext gives the implicit-rejection secret, not an
 * error.
 *
 * @param h the parameter set (MLKEM)
 * @param[out] ss shared secret, 32 bytes
 * @param ct ciphertext, h->ct_len bytes
 * @param sk expanded decapsulation key, h->sk_len bytes; rejected if it fails the hash check
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid sk or an OpenSSL failure.
 */
static PQH_STATUS mlkem_decaps(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    const MLKEM *k = h;
    EVP_PKEY *key;
    EVP_PKEY_CTX *ctx;
    size_t ss_len = MLKEM_SS_LEN;
    int ok;

    pqh_openssl_err_mark();
    key = pqh_openssl_pq_import(k->type, sk, k->sk_len, 1);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("decapsulation key import");
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(pqh_openssl_libctx(), key, NULL);
    ok = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
         EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, k->ct_len) > 0 && ss_len == MLKEM_SS_LEN;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok) {
        return PQH_OPENSSL_FAIL("decapsulation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_512)
static const MLKEM ml_kem_512 = {"ML-KEM-512", 800, 1632, 768};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_512;
const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_512 = {
    mlkem_keypair, mlkem_keypair_from_seed, NULL, mlkem_encaps, NULL, mlkem_decaps, &ml_kem_512,
};
#endif

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_768)
static const MLKEM ml_kem_768 = {"ML-KEM-768", 1184, 2400, 1088};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_768;
const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_768 = {
    mlkem_keypair, mlkem_keypair_from_seed, NULL, mlkem_encaps, NULL, mlkem_decaps, &ml_kem_768,
};
#endif

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_1024)
static const MLKEM ml_kem_1024 = {"ML-KEM-1024", 1568, 3168, 1568};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_1024;
const PQH_COMP_KEM_IMPL pqh_pq_openssl_ml_kem_1024 = {
    mlkem_keypair, mlkem_keypair_from_seed, NULL, mlkem_encaps, NULL, mlkem_decaps, &ml_kem_1024,
};
#endif

#else
typedef int pqh_kem_mlkem_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
