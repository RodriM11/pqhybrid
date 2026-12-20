/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-2 through OpenSSL, with the digests prefetched from pqhybrid's library context. */

#include <openssl/evp.h>

#include "../../../backend/openssl_helpers.h"
#include "../sha2.h"

static const PQH_OSSL_MD mds[] = {PQH_OSSL_MD_SHA256, PQH_OSSL_MD_SHA384, PQH_OSSL_MD_SHA512};
static const size_t lens[] = {32, 48, 64};

/* One-shot digest with the prefetched EVP_MD of the variant. */
PQH_STATUS pqh_sha2_oneshot_openssl(int variant, uint8_t *out, const uint8_t *in, size_t len) {
    unsigned int out_len = 0;

    pqh_openssl_err_mark();
    if (EVP_Digest(in, len, out, &out_len, pqh_openssl_md(mds[variant]), NULL) != 1 ||
        out_len != lens[variant]) {
        return PQH_OPENSSL_FAIL("EVP_Digest");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Allocates the EVP_MD_CTX held by ctx and initialises it for the variant. */
PQH_STATUS pqh_sha2_init_openssl(pqh_sha2_ctx *ctx, int variant) {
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
PQH_STATUS pqh_sha2_update_openssl(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len) {
    pqh_openssl_err_mark();
    if (EVP_DigestUpdate(ctx->state, in, len) != 1) {
        return PQH_OPENSSL_FAIL("EVP_DigestUpdate");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Writes the digest and frees the context, also on failure. */
PQH_STATUS pqh_sha2_final_openssl(pqh_sha2_ctx *ctx, uint8_t *out) {
    unsigned int out_len = 0;
    int ok;

    pqh_openssl_err_mark();
    ok = EVP_DigestFinal_ex(ctx->state, out, &out_len) == 1 && out_len == ctx->out_len;
    pqh_sha2_release_openssl(ctx);
    if (!ok) {
        return PQH_OPENSSL_FAIL("EVP_DigestFinal_ex");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}

/* Frees the context (EVP_MD_CTX_free cleanses the state). */
void pqh_sha2_release_openssl(pqh_sha2_ctx *ctx) {
    EVP_MD_CTX_free(ctx->state);
    ctx->state = NULL;
}
