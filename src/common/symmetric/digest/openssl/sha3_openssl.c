/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-3 and SHAKE through OpenSSL, with the digests prefetched from pqhybrid's library context.
 * Incremental SHAKE output uses EVP_DigestSqueeze() (OpenSSL >= 3.3). */

#include <openssl/evp.h>

#include "../../../backend/openssl_helpers.h"
#include "../sha3.h"

/* Indexed by the PQH_SHA3_V_* variants of sha3.h; output length 0 for the XOFs. */
static const PQH_OSSL_MD mds[] = {PQH_OSSL_MD_SHA3_256, PQH_OSSL_MD_SHA3_384, PQH_OSSL_MD_SHA3_512,
                                  PQH_OSSL_MD_SHAKE128, PQH_OSSL_MD_SHAKE256};
static const size_t lens[] = {32, 48, 64, 0, 0};

/* One-shot SHA-3 digest or SHAKE output of out_len bytes. */
PQH_STATUS pqh_sha3_oneshot_openssl(int variant, uint8_t *out, size_t out_len, const uint8_t *in,
                                    size_t len) {
    EVP_MD_CTX *md_ctx;
    unsigned int fixed_len = 0;
    int ok;

    pqh_openssl_err_mark();
    md_ctx = EVP_MD_CTX_new();
    ok = md_ctx != NULL && EVP_DigestInit_ex2(md_ctx, pqh_openssl_md(mds[variant]), NULL) == 1 &&
         EVP_DigestUpdate(md_ctx, in, len) == 1;
    if (ok && lens[variant] != 0) {
        ok = EVP_DigestFinal_ex(md_ctx, out, &fixed_len) == 1 && fixed_len == out_len;
    } else if (ok) {
        ok = EVP_DigestFinalXOF(md_ctx, out, out_len) == 1;
    }
    EVP_MD_CTX_free(md_ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("digest");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Allocates the EVP_MD_CTX held by ctx and initialises it for the variant. */
PQH_STATUS pqh_sha3_init_openssl(pqh_sha3_ctx *ctx, int variant) {
    EVP_MD_CTX *md_ctx;

    pqh_openssl_err_mark();
    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL || EVP_DigestInit_ex2(md_ctx, pqh_openssl_md(mds[variant]), NULL) != 1) {
        EVP_MD_CTX_free(md_ctx);
        return PQH_OPENSSL_FAIL("digest initialisation");
    }
    ctx->state = md_ctx;
    ctx->out_len = lens[variant];
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Absorbs len bytes. */
PQH_STATUS pqh_sha3_update_openssl(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len) {
    pqh_openssl_err_mark();
    if (EVP_DigestUpdate(ctx->state, in, len) != 1) {
        return PQH_OPENSSL_FAIL("EVP_DigestUpdate");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* SHA-3 only: writes the digest and frees the context, also on failure. */
PQH_STATUS pqh_sha3_final_openssl(pqh_sha3_ctx *ctx, uint8_t *out) {
    unsigned int out_len = 0;
    int ok;

    pqh_openssl_err_mark();
    ok = EVP_DigestFinal_ex(ctx->state, out, &out_len) == 1 && out_len == ctx->out_len;
    pqh_sha3_release_openssl(ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("EVP_DigestFinal_ex");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* SHAKE only: the next out_len bytes of output. */
PQH_STATUS pqh_sha3_squeeze_openssl(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len) {
    pqh_openssl_err_mark();
    if (EVP_DigestSqueeze(ctx->state, out, out_len) != 1) {
        return PQH_OPENSSL_FAIL("EVP_DigestSqueeze");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Frees the context (EVP_MD_CTX_free cleanses the state). */
void pqh_sha3_release_openssl(pqh_sha3_ctx *ctx) {
    EVP_MD_CTX_free(ctx->state);
    ctx->state = NULL;
}
