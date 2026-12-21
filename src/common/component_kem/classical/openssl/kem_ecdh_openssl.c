/* SPDX-License-Identifier: Apache-2.0 */

/* ECDH on NIST P-256 and P-384 through OpenSSL (docs/DESIGN.md, sections 7.2 and 7.4).
 * Public keys and ciphertexts are SEC1 uncompressed points, checked to be on the curve;
 * private keys fixed-length big-endian scalars in [1, n-1]; the shared secret is the
 * fixed-length x-coordinate of the product. Encapsulation generates an ephemeral key pair whose
 * public key is the ciphertext. Seed key generation takes the private scalar as the seed, as
 * X25519/X448 do, and computes the public key Q = d * G (SEC 1, section 3.2.1): constructions
 * that store only the private key (LAMPS composite KEM) recover the public key with it. */

#include <string.h>

#include "../../../backend/openssl_helpers.h"
#include "../../component_kem.h"

/* Compiled only when one of its components is in the build. */
#if defined(PQH_COMP_ENABLED_ECDH_P256) || defined(PQH_COMP_ENABLED_ECDH_P384)

/**
 * Generates a key pair.
 *
 * @param h the curve (PQH_OSSL_CURVE)
 * @param[out] pk SEC1 uncompressed public point, 1 + 2 * len bytes
 * @param[out] sk private scalar, len bytes, big-endian
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS ecdh_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    pqh_openssl_err_mark();
    if (pqh_openssl_ec_keygen(h, pk, sk, NULL) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Derives the key pair of a private scalar: sk is the seed, pk = d * G.
 *
 * @param h the curve (PQH_OSSL_CURVE)
 * @param[out] pk SEC1 uncompressed public point, 1 + 2 * len bytes
 * @param[out] sk private scalar, len bytes, a copy of the seed
 * @param seed private scalar d, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS, or PQH_ERROR for a scalar out of range or an OpenSSL failure.
 */
static PQH_STATUS ecdh_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                         const uint8_t *seed) {
    const PQH_OSSL_CURVE *curve = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_ec_public_from_private(curve, seed, pk) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("public key computation");
    }
    memcpy(sk, seed, curve->len);
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Encapsulates: generates an ephemeral key pair, whose public key is the ciphertext, and runs
 * ECDH with pk. The ephemeral private key is cleansed.
 *
 * @param h the curve (PQH_OSSL_CURVE)
 * @param[out] ct ciphertext (ephemeral public point), 1 + 2 * len bytes
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @param pk recipient's public point, 1 + 2 * len bytes; must be uncompressed and on the curve
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid pk or an OpenSSL failure.
 */
static PQH_STATUS ecdh_encaps(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const PQH_OSSL_CURVE *curve = h;
    uint8_t esk[48];
    EVP_PKEY *eph = NULL, *peer;
    PQH_STATUS ret;

    pqh_openssl_err_mark();
    peer = pqh_openssl_ec_public(curve, pk);
    if (peer == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERROR;
    }
    ret = pqh_openssl_ec_keygen(curve, ct, esk, &eph);
    PQH_MEM_cleanse(esk, sizeof(esk));
    if (ret != PQH_SUCCESS) {
        EVP_PKEY_free(peer);
        return PQH_OPENSSL_FAIL("ephemeral key generation");
    }
    ret = pqh_openssl_derive(eph, peer, ss, curve->len);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(peer);
    if (ret != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key agreement");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Decapsulates: runs ECDH between sk and the ephemeral public point ct.
 *
 * @param h the curve (PQH_OSSL_CURVE)
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @param ct ciphertext (ephemeral public point), 1 + 2 * len bytes; must be uncompressed and on
 *        the curve
 * @param sk private scalar, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid ct or sk or an OpenSSL failure.
 */
static PQH_STATUS ecdh_decaps(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    const PQH_OSSL_CURVE *curve = h;
    EVP_PKEY *priv, *peer;
    PQH_STATUS ret;

    pqh_openssl_err_mark();
    priv = pqh_openssl_ec_private(curve, sk);
    if (priv == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    peer = pqh_openssl_ec_public(curve, ct);
    if (peer == NULL) {
        EVP_PKEY_free(priv);
        PQH_OPENSSL_REJECT("ciphertext import");
        return PQH_ERROR;
    }
    ret = pqh_openssl_derive(priv, peer, ss, curve->len);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    if (ret != PQH_SUCCESS) {
        PQH_OPENSSL_REJECT("key agreement");
        return PQH_ERROR;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_COMP_ENABLED_ECDH_P256)
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p256;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p256 = {
    ecdh_keypair, ecdh_keypair_from_seed, ecdh_encaps, ecdh_decaps, &pqh_openssl_curve_p256,
};
#endif

#if defined(PQH_COMP_ENABLED_ECDH_P384)
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p384;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p384 = {
    ecdh_keypair, ecdh_keypair_from_seed, ecdh_encaps, ecdh_decaps, &pqh_openssl_curve_p384,
};
#endif

#else
typedef int pqh_kem_ecdh_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
