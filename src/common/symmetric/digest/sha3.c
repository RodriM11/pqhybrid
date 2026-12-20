/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-3 and SHAKE: argument checks and compile-time dispatch to the symmetric backend. */

#include "sha3.h"

#if defined(PQH_SYMMETRIC_BACKEND_OPENSSL)
#define BACKEND(f) pqh_sha3_##f##_openssl
#else
#error "no symmetric backend selected (PQH_SYMMETRIC_BACKEND)"
#endif

/**
 * Checks the arguments and the initialisation, then calls the backend's one-shot digest or XOF.
 *
 * @param variant one of PQH_SHA3_V_*
 * @param[out] out digest or XOF output; may be NULL if out_len is 0
 * @param out_len output length
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return As pqh_sha3_256() and pqh_shake128().
 */
static PQH_STATUS oneshot(int variant, uint8_t *out, size_t out_len, const uint8_t *in,
                          size_t len) {
    if ((out == NULL && out_len > 0) || (in == NULL && len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    if (out_len == 0) {
        return PQH_SUCCESS;
    }
    return BACKEND(oneshot)(variant, out, out_len, in, len);
}

/* One-shot SHA3-256/384/512 and SHAKE128/256 (sha3.h). */
PQH_STATUS pqh_sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    return out == NULL ? PQH_ERR_INVALID_ARG : oneshot(PQH_SHA3_V_256, out, 32, in, len);
}

PQH_STATUS pqh_sha3_384(uint8_t out[48], const uint8_t *in, size_t len) {
    return out == NULL ? PQH_ERR_INVALID_ARG : oneshot(PQH_SHA3_V_384, out, 48, in, len);
}

PQH_STATUS pqh_sha3_512(uint8_t out[64], const uint8_t *in, size_t len) {
    return out == NULL ? PQH_ERR_INVALID_ARG : oneshot(PQH_SHA3_V_512, out, 64, in, len);
}

PQH_STATUS pqh_shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t len) {
    return oneshot(PQH_SHA3_V_SHAKE128, out, out_len, in, len);
}

PQH_STATUS pqh_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t len) {
    return oneshot(PQH_SHA3_V_SHAKE256, out, out_len, in, len);
}

/**
 * Clears the context, checks the initialisation and lets the backend set the context up.
 *
 * @param[out] ctx the context
 * @param variant one of PQH_SHA3_V_*
 * @return As pqh_sha3_256_init().
 */
static PQH_STATUS init(pqh_sha3_ctx *ctx, int variant) {
    if (ctx == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ctx->state = NULL;
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    return BACKEND(init)(ctx, variant);
}

/* Incremental SHA-3 and SHAKE (sha3.h). */
PQH_STATUS pqh_sha3_256_init(pqh_sha3_ctx *ctx) {
    return init(ctx, PQH_SHA3_V_256);
}

PQH_STATUS pqh_sha3_384_init(pqh_sha3_ctx *ctx) {
    return init(ctx, PQH_SHA3_V_384);
}

PQH_STATUS pqh_sha3_512_init(pqh_sha3_ctx *ctx) {
    return init(ctx, PQH_SHA3_V_512);
}

PQH_STATUS pqh_shake128_init(pqh_sha3_ctx *ctx) {
    return init(ctx, PQH_SHA3_V_SHAKE128);
}

PQH_STATUS pqh_shake256_init(pqh_sha3_ctx *ctx) {
    return init(ctx, PQH_SHA3_V_SHAKE256);
}

PQH_STATUS pqh_sha3_update(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len) {
    if (ctx == NULL || ctx->state == NULL || (in == NULL && len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    return BACKEND(update)(ctx, in, len);
}

PQH_STATUS pqh_sha3_final(pqh_sha3_ctx *ctx, uint8_t *out) {
    if (ctx == NULL || ctx->state == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    if (out == NULL || ctx->out_len == 0) {
        BACKEND(release)(ctx);
        return PQH_ERR_INVALID_ARG;
    }
    return BACKEND(final)(ctx, out);
}

PQH_STATUS pqh_shake_squeeze(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len) {
    if (ctx == NULL || ctx->state == NULL || ctx->out_len != 0 || (out == NULL && out_len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    if (out_len == 0) {
        return PQH_SUCCESS;
    }
    return BACKEND(squeeze)(ctx, out, out_len);
}

void pqh_sha3_release(pqh_sha3_ctx *ctx) {
    if (ctx != NULL && ctx->state != NULL) {
        BACKEND(release)(ctx);
    }
}
