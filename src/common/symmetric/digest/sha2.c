/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-2: argument checks and compile-time dispatch to the symmetric backend. */

#include "sha2.h"

#if defined(PQH_SYMMETRIC_BACKEND_OPENSSL)
#define BACKEND(f) pqh_sha2_##f##_openssl
#else
#error "no symmetric backend selected (PQH_SYMMETRIC_BACKEND)"
#endif

/**
 * Checks the arguments and the initialisation, then calls the backend's one-shot digest.
 *
 * @param variant PQH_SHA2_256, PQH_SHA2_384 or PQH_SHA2_512
 * @param[out] out digest
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return As pqh_sha256().
 */
static PQH_STATUS oneshot(int variant, uint8_t *out, const uint8_t *in, size_t len) {
    if (out == NULL || (in == NULL && len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    return BACKEND(oneshot)(variant, out, in, len);
}

/* One-shot SHA-256, SHA-384 and SHA-512 (sha2.h). */
PQH_STATUS pqh_sha256(uint8_t out[32], const uint8_t *in, size_t len) {
    return oneshot(PQH_SHA2_256, out, in, len);
}

PQH_STATUS pqh_sha384(uint8_t out[48], const uint8_t *in, size_t len) {
    return oneshot(PQH_SHA2_384, out, in, len);
}

PQH_STATUS pqh_sha512(uint8_t out[64], const uint8_t *in, size_t len) {
    return oneshot(PQH_SHA2_512, out, in, len);
}

/**
 * Clears the context, checks the initialisation and lets the backend set the context up.
 *
 * @param[out] ctx the context
 * @param variant PQH_SHA2_256, PQH_SHA2_384 or PQH_SHA2_512
 * @return As pqh_sha256_init().
 */
static PQH_STATUS init(pqh_sha2_ctx *ctx, int variant) {
    if (ctx == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ctx->state = NULL;
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    return BACKEND(init)(ctx, variant);
}

/* Incremental SHA-256, SHA-384 and SHA-512 (sha2.h). */
PQH_STATUS pqh_sha256_init(pqh_sha2_ctx *ctx) {
    return init(ctx, PQH_SHA2_256);
}

PQH_STATUS pqh_sha384_init(pqh_sha2_ctx *ctx) {
    return init(ctx, PQH_SHA2_384);
}

PQH_STATUS pqh_sha512_init(pqh_sha2_ctx *ctx) {
    return init(ctx, PQH_SHA2_512);
}

PQH_STATUS pqh_sha2_update(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len) {
    if (ctx == NULL || ctx->state == NULL || (in == NULL && len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    return BACKEND(update)(ctx, in, len);
}

PQH_STATUS pqh_sha2_final(pqh_sha2_ctx *ctx, uint8_t *out) {
    if (ctx == NULL || ctx->state == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    if (out == NULL) {
        BACKEND(release)(ctx);
        return PQH_ERR_INVALID_ARG;
    }
    return BACKEND(final)(ctx, out);
}

void pqh_sha2_release(pqh_sha2_ctx *ctx) {
    if (ctx != NULL && ctx->state != NULL) {
        BACKEND(release)(ctx);
    }
}
