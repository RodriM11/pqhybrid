/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-256, SHA-384 and SHA-512 (FIPS 180-4), one-shot and incremental (docs/DESIGN.md,
 * section 8). Internal; not installed. Return values as described in digest.h. */

#ifndef PQH_SHA2_H
#define PQH_SHA2_H

#include "../../internal.h"

/**
 * One-shot SHA-256, SHA-384 and SHA-512: out = hash(in).
 *
 * @param[out] out digest: 32, 48 or 64 bytes
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 *         PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha256(uint8_t out[32], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha384(uint8_t out[48], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha512(uint8_t out[64], const uint8_t *in, size_t len);

/* Incremental hashing. The state is owned by the backend selected in the build (OpenSSL: an
 * EVP_MD_CTX). After a successful init, the context must end with pqh_sha2_final() or
 * pqh_sha2_release(), which free it; both are no-ops on a released context. */
typedef struct {
    void *state;    /* backend state; NULL when released */
    size_t out_len; /* digest length */
} pqh_sha2_ctx;

/**
 * Starts an incremental SHA-256, SHA-384 or SHA-512 hash.
 *
 * @param[out] ctx context to set up; its state is NULL on failure
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG if ctx is NULL; PQH_ERR_NOT_INIT before PQH_init();
 *         PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha256_init(pqh_sha2_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha384_init(pqh_sha2_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha512_init(pqh_sha2_ctx *ctx);

/**
 * Absorbs input into an incremental hash.
 *
 * @param ctx context set up by an init function and not yet finished
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a released context or a NULL buffer; PQH_ERROR if
 *         the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_update(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len);

/**
 * Finishes an incremental hash and releases the context, also on failure.
 *
 * @param ctx context set up by an init function
 * @param[out] out digest, ctx->out_len bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a released context or a NULL out; PQH_ERROR if
 *         the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_final(pqh_sha2_ctx *ctx, uint8_t *out);

/**
 * Abandons an incremental hash and releases the context. No-op on a released context or NULL.
 *
 * @param ctx the context
 */
PQH_INTERNAL void pqh_sha2_release(pqh_sha2_ctx *ctx);

/**
 * OpenSSL one-shot digest, called by sha2.c after its argument checks.
 *
 * @param variant PQH_SHA2_256, PQH_SHA2_384 or PQH_SHA2_512
 * @param[out] out digest
 * @param in input
 * @param len input length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_oneshot_openssl(int variant, uint8_t *out, const uint8_t *in,
                                                 size_t len);

/**
 * OpenSSL implementation of the init functions: allocates the EVP_MD_CTX held by ctx.
 *
 * @param[out] ctx the context
 * @param variant PQH_SHA2_256, PQH_SHA2_384 or PQH_SHA2_512
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_init_openssl(pqh_sha2_ctx *ctx, int variant);

/**
 * OpenSSL implementation of pqh_sha2_update().
 *
 * @param ctx context with a non-NULL state
 * @param in input
 * @param len input length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_update_openssl(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len);

/**
 * OpenSSL implementation of pqh_sha2_final(); releases the context, also on failure.
 *
 * @param ctx context with a non-NULL state
 * @param[out] out digest, ctx->out_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha2_final_openssl(pqh_sha2_ctx *ctx, uint8_t *out);

/**
 * OpenSSL implementation of pqh_sha2_release(): frees the context, whose state is cleansed.
 *
 * @param ctx context with a non-NULL state
 */
PQH_INTERNAL void pqh_sha2_release_openssl(pqh_sha2_ctx *ctx);

/* variant argument of the backend functions */
#define PQH_SHA2_256 0
#define PQH_SHA2_384 1
#define PQH_SHA2_512 2

#endif /* PQH_SHA2_H */
