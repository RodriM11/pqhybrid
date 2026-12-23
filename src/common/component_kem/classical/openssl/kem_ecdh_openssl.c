/* SPDX-License-Identifier: Apache-2.0 */

/* ECDH on NIST P-256 and P-384 through OpenSSL (docs/DESIGN.md, sections 7.2 and 7.4).
 * Public keys and ciphertexts are SEC1 uncompressed points, checked to be on the curve;
 * private keys fixed-length big-endian scalars in [1, n-1]; the shared secret is the
 * fixed-length x-coordinate of the product. Encapsulation generates an ephemeral key pair whose
 * public key is the ciphertext; encaps_derand takes the ephemeral private scalar as input. Key
 * generation and the public key of a private scalar (pk_from_sk) are the EC key operations shared
 * with ECDSA (openssl_helpers.h). */

#include "../../../backend/openssl_helpers.h"
#include "../../component_kem.h"

/* Compiled only when one of its components is in the build. */
#if defined(PQH_COMP_ENABLED_ECDH_P256) || defined(PQH_COMP_ENABLED_ECDH_P384)

/**
 * The agreement step of encapsulation: runs ECDH between the ephemeral key and the recipient's,
 * then frees both.
 *
 * @param curve the curve
 * @param eph ephemeral private key, freed here
 * @param peer recipient's public key, freed here
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS ecdh_agree(const PQH_OSSL_CURVE *curve, EVP_PKEY *eph, EVP_PKEY *peer,
                             uint8_t *ss) {
    PQH_STATUS ret = pqh_openssl_derive(eph, peer, ss, curve->len);

    EVP_PKEY_free(eph);
    EVP_PKEY_free(peer);
    if (ret != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key agreement");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Imports and validates the recipient's public key of an encapsulation; done first, so that an
 * invalid pk is rejected before any ephemeral key is made.
 *
 * @param curve the curve
 * @param pk recipient's public point, 1 + 2 * len bytes; must be uncompressed and on the curve
 * @return The key (freed by the caller), or NULL for an invalid pk (logged).
 */
static EVP_PKEY *ecdh_peer(const PQH_OSSL_CURVE *curve, const uint8_t *pk) {
    EVP_PKEY *peer = pqh_openssl_ec_public(curve, pk);

    if (peer == NULL) {
        PQH_OPENSSL_REJECT("public key import");
    }
    return peer;
}

/**
 * Encapsulates: generates an ephemeral key pair, whose public key is the ciphertext, and runs
 * ECDH with pk. The ephemeral private key is cleansed.
 *
 * @param h the component (PQH_OSSL_EC_COMP)
 * @param[out] ct ciphertext (ephemeral public point), 1 + 2 * len bytes
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @param pk recipient's public point, 1 + 2 * len bytes; must be uncompressed and on the curve
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid pk or an OpenSSL failure.
 */
static PQH_STATUS ecdh_encaps(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const PQH_OSSL_CURVE *curve = ((const PQH_OSSL_EC_COMP *)h)->curve;
    uint8_t esk[48];
    EVP_PKEY *eph = NULL, *peer;
    PQH_STATUS ret;

    pqh_openssl_err_mark();
    peer = ecdh_peer(curve, pk);
    if (peer == NULL) {
        return PQH_ERROR;
    }
    ret = pqh_openssl_ec_keygen(curve, ct, esk, &eph);
    PQH_MEM_cleanse(esk, sizeof(esk));
    if (ret != PQH_SUCCESS) {
        EVP_PKEY_free(peer);
        return PQH_OPENSSL_FAIL("ephemeral key generation");
    }
    return ecdh_agree(curve, eph, peer, ss);
}

/**
 * Encapsulates with the given ephemeral private scalar (encaps_derand): the ciphertext is its
 * public point, and the shared secret the ECDH output with pk.
 *
 * @param h the component (PQH_OSSL_EC_COMP)
 * @param[out] ct ciphertext (ephemeral public point), 1 + 2 * len bytes
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @param pk recipient's public point, 1 + 2 * len bytes; must be uncompressed and on the curve
 * @param coins ephemeral private scalar, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid pk, a scalar out of range or an OpenSSL
 *         failure.
 */
static PQH_STATUS ecdh_encaps_derand(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                                     const uint8_t *coins) {
    const PQH_OSSL_CURVE *curve = ((const PQH_OSSL_EC_COMP *)h)->curve;
    EVP_PKEY *eph, *peer;

    pqh_openssl_err_mark();
    peer = ecdh_peer(curve, pk);
    if (peer == NULL) {
        return PQH_ERROR;
    }
    eph = pqh_openssl_ec_private(curve, coins);
    if (eph == NULL) {
        EVP_PKEY_free(peer);
        return PQH_OPENSSL_FAIL("ephemeral key import");
    }
    if (pqh_openssl_ec_comp_pk_from_sk(h, ct, coins) != PQH_SUCCESS) {
        EVP_PKEY_free(eph);
        EVP_PKEY_free(peer);
        pqh_openssl_err_pop(); /* pk_from_sk logged its failure under its own mark */
        return PQH_ERROR;
    }
    return ecdh_agree(curve, eph, peer, ss);
}

/**
 * Decapsulates: runs ECDH between sk and the ephemeral public point ct.
 *
 * @param h the component (PQH_OSSL_EC_COMP)
 * @param[out] ss shared secret (x-coordinate), len bytes
 * @param ct ciphertext (ephemeral public point), 1 + 2 * len bytes; must be uncompressed and on
 *        the curve
 * @param sk private scalar, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS, or PQH_ERROR for an invalid ct or sk or an OpenSSL failure.
 */
static PQH_STATUS ecdh_decaps(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    const PQH_OSSL_CURVE *curve = ((const PQH_OSSL_EC_COMP *)h)->curve;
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
static const PQH_OSSL_EC_COMP ecdh_p256 = {&pqh_openssl_curve_p256};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p256;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p256 = {
    pqh_openssl_ec_comp_keypair,
    NULL,
    pqh_openssl_ec_comp_pk_from_sk,
    ecdh_encaps,
    ecdh_encaps_derand,
    ecdh_decaps,
    &ecdh_p256,
};
#endif

#if defined(PQH_COMP_ENABLED_ECDH_P384)
static const PQH_OSSL_EC_COMP ecdh_p384 = {&pqh_openssl_curve_p384};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p384;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_ecdh_p384 = {
    pqh_openssl_ec_comp_keypair,
    NULL,
    pqh_openssl_ec_comp_pk_from_sk,
    ecdh_encaps,
    ecdh_encaps_derand,
    ecdh_decaps,
    &ecdh_p384,
};
#endif

#else
typedef int pqh_kem_ecdh_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
