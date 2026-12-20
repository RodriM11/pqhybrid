/* SPDX-License-Identifier: Apache-2.0 */

/* X25519 and X448 through OpenSSL (docs/DESIGN.md, sections 7.2 and 7.4). Keys are the raw
 * RFC 7748 byte strings; the seed of keypair_from_seed is the private key itself. Encapsulation
 * generates an ephemeral key pair: the ciphertext is its public key and the shared secret the
 * X25519/X448 output. OpenSSL rejects an all-zero output (a small-order peer point): encaps and
 * decaps then fail. */

#include "../../../backend/openssl_helpers.h"
#include "../../component_kem.h"

/* Compiled only when one of its components is in the build. */
#if defined(PQH_COMP_ENABLED_X25519) || defined(PQH_COMP_ENABLED_X448)

typedef struct {
    const char *type; /* OpenSSL key type */
    size_t len;       /* key, ciphertext and shared secret length */
} XDH;

/**
 * Generates a key pair with OpenSSL's key generation.
 *
 * @param h the XDH parameters (key type and length)
 * @param[out] pk public key, h->len bytes
 * @param[out] sk private key, h->len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS xdh_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const XDH *x = h;

    pqh_openssl_err_mark();
    if (pqh_openssl_raw_keygen(x->type, x->len, pk, sk, NULL) != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("key generation");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Derives a key pair from a seed: the seed is the private key and OpenSSL derives the public key.
 *
 * @param h the XDH parameters
 * @param[out] pk public key, h->len bytes
 * @param[out] sk private key (a copy of the seed), h->len bytes
 * @param seed seed, h->len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS xdh_keypair_from_seed(const void *h, uint8_t *pk, uint8_t *sk,
                                        const uint8_t *seed) {
    const XDH *x = h;
    EVP_PKEY *key;

    pqh_openssl_err_mark();
    key = pqh_openssl_raw_private(x->type, x->len, seed, pk);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    EVP_PKEY_free(key);
    for (size_t i = 0; i < x->len; i++) {
        sk[i] = seed[i];
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Encapsulates: generates an ephemeral key pair, whose public key is the ciphertext, and agrees
 * on a shared secret with pk. The ephemeral private key is cleansed.
 *
 * @param h the XDH parameters
 * @param[out] ct ciphertext (ephemeral public key), h->len bytes
 * @param[out] ss shared secret, h->len bytes
 * @param pk recipient's public key, h->len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails or the output is all zero (small-order
 *         pk).
 */
static PQH_STATUS xdh_encaps(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const XDH *x = h;
    uint8_t esk[56];
    EVP_PKEY *eph = NULL, *peer;
    PQH_STATUS ret;

    pqh_openssl_err_mark();
    peer = pqh_openssl_raw_public(x->type, x->len, pk);
    if (peer == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERROR;
    }
    ret = pqh_openssl_raw_keygen(x->type, x->len, ct, esk, &eph);
    PQH_MEM_cleanse(esk, sizeof(esk));
    if (ret != PQH_SUCCESS) {
        EVP_PKEY_free(peer);
        return PQH_OPENSSL_FAIL("ephemeral key generation");
    }
    ret = pqh_openssl_derive(eph, peer, ss, x->len);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(peer);
    if (ret != PQH_SUCCESS) {
        PQH_OPENSSL_REJECT("key agreement");
        return PQH_ERROR;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Decapsulates: agrees on the shared secret between sk and the ephemeral public key ct.
 *
 * @param h the XDH parameters
 * @param[out] ss shared secret, h->len bytes
 * @param ct ciphertext (ephemeral public key), h->len bytes
 * @param sk private key, h->len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails or the output is all zero (small-order
 *         ct).
 */
static PQH_STATUS xdh_decaps(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    const XDH *x = h;
    EVP_PKEY *priv, *peer;
    PQH_STATUS ret;

    pqh_openssl_err_mark();
    priv = pqh_openssl_raw_private(x->type, x->len, sk, NULL);
    if (priv == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    peer = pqh_openssl_raw_public(x->type, x->len, ct);
    if (peer == NULL) {
        EVP_PKEY_free(priv);
        PQH_OPENSSL_REJECT("ciphertext import");
        return PQH_ERROR;
    }
    ret = pqh_openssl_derive(priv, peer, ss, x->len);
    EVP_PKEY_free(priv);
    EVP_PKEY_free(peer);
    if (ret != PQH_SUCCESS) {
        PQH_OPENSSL_REJECT("key agreement");
        return PQH_ERROR;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_COMP_ENABLED_X25519)
static const XDH x25519 = {"X25519", 32};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_x25519;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_x25519 = {
    xdh_keypair, xdh_keypair_from_seed, xdh_encaps, xdh_decaps, &x25519,
};
#endif

#if defined(PQH_COMP_ENABLED_X448)
static const XDH x448 = {"X448", 56};
PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_classical_openssl_x448;
const PQH_COMP_KEM_IMPL pqh_classical_openssl_x448 = {
    xdh_keypair, xdh_keypair_from_seed, xdh_encaps, xdh_decaps, &x448,
};
#endif

#else
typedef int pqh_kem_xdh_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
