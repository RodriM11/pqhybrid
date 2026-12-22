/* SPDX-License-Identifier: Apache-2.0 */

/* ECDSA on NIST P-256 with SHA-256 and P-384 with SHA-384 through OpenSSL (docs/DESIGN.md,
 * sections 7.2 and 7.4). Public keys are SEC1 uncompressed points, private keys fixed-length
 * big-endian scalars in [1, n-1], signatures DER-encoded (r, s). Key generation and the public key
 * of a private scalar (pk_from_sk) are the EC key operations shared with ECDH (openssl_helpers.h).
 * The message is hashed by the component. Nonces come from the DRBG of pqhybrid's library context.
 * OpenSSL accepts only the canonical DER encoding of a signature. */

#include "../../../backend/openssl_helpers.h"
#include "../../component_sig.h"

/* Compiled only when one of its components is in the build. */
#if defined(PQH_COMP_ENABLED_ECDSA_P256_SHA256) || defined(PQH_COMP_ENABLED_ECDSA_P384_SHA384)

/* The curve first (PQH_OSSL_EC_COMP), for the shared EC key operations. */
typedef struct {
    PQH_OSSL_EC_COMP ec;
    PQH_OSSL_MD md;
} ECDSA;

/**
 * Hashes a message with the component's digest and signs it; the nonce comes from the DRBG of
 * pqhybrid's library context.
 *
 * @param h the ECDSA parameters (curve and digest)
 * @param[out] sig DER signature
 * @param[in,out] sig_len capacity of sig on entry, signature length on return
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx unused (no context support)
 * @param ctxlen must be 0
 * @param sk private scalar, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a non-empty context; PQH_ERROR for an invalid sk or
 *         an OpenSSL failure.
 */
static PQH_STATUS ecdsa_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const ECDSA *e = h;
    EVP_PKEY *key;
    EVP_MD_CTX *md_ctx;
    size_t len = *sig_len;
    PQH_STATUS ret = PQH_ERROR;

    (void)ctx;
    if (ctxlen != 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    pqh_openssl_err_mark();
    key = pqh_openssl_ec_private(e->ec.curve, sk);
    if (key == NULL) {
        return PQH_OPENSSL_FAIL("private key import");
    }
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx != NULL &&
        EVP_DigestSignInit_ex(md_ctx, NULL, pqh_openssl_md_name(e->md), pqh_openssl_libctx(), NULL,
                              key, NULL) > 0 &&
        EVP_DigestSign(md_ctx, sig, &len, m, mlen) > 0) {
        ret = PQH_SUCCESS;
    }
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    if (ret != PQH_SUCCESS) {
        return PQH_OPENSSL_FAIL("signing");
    }
    *sig_len = len;
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/**
 * Verifies a DER signature of a message; only the canonical encoding is accepted.
 *
 * @param h the ECDSA parameters (curve and digest)
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig DER signature
 * @param sig_len signature length
 * @param ctx unused (no context support)
 * @param ctxlen must be 0
 * @param pk SEC1 uncompressed public point, 1 + 2 * len bytes
 * @return PQH_SUCCESS for a valid signature; PQH_ERR_VERIFY for an invalid signature or public
 *         key; PQH_ERR_UNSUPPORTED for a non-empty context; PQH_ERROR if OpenSSL fails.
 */
static PQH_STATUS ecdsa_verify(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                               size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *pk) {
    const ECDSA *e = h;
    EVP_PKEY *key;
    EVP_MD_CTX *md_ctx;
    int ok;

    (void)ctx;
    if (ctxlen != 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    pqh_openssl_err_mark();
    key = pqh_openssl_ec_public(e->ec.curve, pk);
    if (key == NULL) {
        PQH_OPENSSL_REJECT("public key import");
        return PQH_ERR_VERIFY;
    }
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL || EVP_DigestVerifyInit_ex(md_ctx, NULL, pqh_openssl_md_name(e->md),
                                                  pqh_openssl_libctx(), NULL, key, NULL) <= 0) {
        EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(key);
        return PQH_OPENSSL_FAIL("verification set-up");
    }
    ok = EVP_DigestVerify(md_ctx, sig, sig_len, m, mlen) == 1;
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(key);
    if (!ok) {
        PQH_OPENSSL_REJECT("verification");
        return PQH_ERR_VERIFY;
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

#if defined(PQH_COMP_ENABLED_ECDSA_P256_SHA256)
static const ECDSA ecdsa_p256_sha256 = {{&pqh_openssl_curve_p256}, PQH_OSSL_MD_SHA256};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_classical_openssl_ecdsa_p256_sha256;
const PQH_COMP_SIG_IMPL pqh_classical_openssl_ecdsa_p256_sha256 = {
    pqh_openssl_ec_comp_keypair, NULL, pqh_openssl_ec_comp_pk_from_sk, ecdsa_sign, ecdsa_verify,
    &ecdsa_p256_sha256,
};
#endif

#if defined(PQH_COMP_ENABLED_ECDSA_P384_SHA384)
static const ECDSA ecdsa_p384_sha384 = {{&pqh_openssl_curve_p384}, PQH_OSSL_MD_SHA384};
PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_classical_openssl_ecdsa_p384_sha384;
const PQH_COMP_SIG_IMPL pqh_classical_openssl_ecdsa_p384_sha384 = {
    pqh_openssl_ec_comp_keypair, NULL, pqh_openssl_ec_comp_pk_from_sk, ecdsa_sign, ecdsa_verify,
    &ecdsa_p384_sha384,
};
#endif

#else
typedef int pqh_sig_ecdsa_openssl_empty; /* ISO C forbids an empty translation unit */
#endif
