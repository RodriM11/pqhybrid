/* SPDX-License-Identifier: Apache-2.0 */

/* SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), one-shot and incremental
 * (docs/DESIGN.md, section 8). Internal; not installed. Return values as described in
 * digest.h. */

#ifndef PQH_SHA3_H
#define PQH_SHA3_H

#include "../../internal.h"

/**
 * One-shot SHA3-256, SHA3-384 and SHA3-512: out = hash(in).
 *
 * @param[out] out digest: 32, 48 or 64 bytes
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 *         PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_256(uint8_t out[32], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_384(uint8_t out[48], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_512(uint8_t out[64], const uint8_t *in, size_t len);

/**
 * One-shot SHAKE128 and SHAKE256: out_len bytes of output for input in.
 *
 * @param[out] out output; may be NULL if out_len is 0
 * @param out_len output length; 0 is valid
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL buffer; PQH_ERR_NOT_INIT before
 *         PQH_init(); PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);

/* Incremental hashing, as pqh_sha2_ctx (sha2.h). For SHA3-256/384/512, absorb with
 * pqh_sha3_update() and end with pqh_sha3_final(). For SHAKE, absorb, then call
 * pqh_shake_squeeze() as many times as needed (no more absorbing after the first squeeze), and
 * end with pqh_sha3_release(). */
typedef struct {
    void *state;    /* backend state; NULL when released */
    size_t out_len; /* digest length; 0 for SHAKE */
} pqh_sha3_ctx;

/**
 * Starts an incremental SHA3-256, SHA3-384, SHA3-512, SHAKE128 or SHAKE256 computation.
 *
 * @param[out] ctx context to set up; its state is NULL on failure
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG if ctx is NULL; PQH_ERR_NOT_INIT before PQH_init();
 *         PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_256_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha3_384_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha3_512_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_shake128_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_shake256_init(pqh_sha3_ctx *ctx);

/**
 * Absorbs input. For SHAKE, only before the first squeeze.
 *
 * @param ctx context set up by an init function and not yet finished
 * @param in input; may be NULL if len is 0
 * @param len input length
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a released context or a NULL buffer; PQH_ERROR if
 *         the backend fails (including absorbing after a squeeze).
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_update(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len);

/**
 * SHA3-256/384/512 only: finishes the hash and releases the context, also on failure.
 *
 * @param ctx context set up by pqh_sha3_256_init(), pqh_sha3_384_init() or pqh_sha3_512_init()
 * @param[out] out digest, ctx->out_len bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a released or SHAKE context (which is then
 *         released) or a NULL out; PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_final(pqh_sha3_ctx *ctx, uint8_t *out);

/**
 * SHAKE only: the next bytes of output. May be called repeatedly.
 *
 * @param ctx context set up by pqh_shake128_init() or pqh_shake256_init()
 * @param[out] out output; may be NULL if out_len is 0
 * @param out_len number of bytes; 0 is valid
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a released or non-SHAKE context or a NULL out;
 *         PQH_ERROR if the backend fails.
 */
PQH_INTERNAL PQH_STATUS pqh_shake_squeeze(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len);

/**
 * Releases a context (the only way to end a SHAKE computation). No-op on a released context or
 * NULL.
 *
 * @param ctx the context
 */
PQH_INTERNAL void pqh_sha3_release(pqh_sha3_ctx *ctx);

/* variant argument of the backend functions */
#define PQH_SHA3_V_256      0
#define PQH_SHA3_V_384      1
#define PQH_SHA3_V_512      2
#define PQH_SHA3_V_SHAKE128 3
#define PQH_SHA3_V_SHAKE256 4

/**
 * OpenSSL one-shot digest or XOF, called by sha3.c after its argument checks.
 *
 * @param variant one of PQH_SHA3_V_*
 * @param[out] out digest or XOF output
 * @param out_len output length
 * @param in input
 * @param len input length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_oneshot_openssl(int variant, uint8_t *out, size_t out_len,
                                                 const uint8_t *in, size_t len);

/**
 * OpenSSL implementation of the init functions: allocates the EVP_MD_CTX held by ctx.
 *
 * @param[out] ctx the context
 * @param variant one of PQH_SHA3_V_*
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_init_openssl(pqh_sha3_ctx *ctx, int variant);

/**
 * OpenSSL implementation of pqh_sha3_update().
 *
 * @param ctx context with a non-NULL state
 * @param in input
 * @param len input length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_update_openssl(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len);

/**
 * OpenSSL implementation of pqh_sha3_final(); releases the context, also on failure.
 *
 * @param ctx context with a non-NULL state
 * @param[out] out digest, ctx->out_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_final_openssl(pqh_sha3_ctx *ctx, uint8_t *out);

/**
 * OpenSSL implementation of pqh_shake_squeeze() (EVP_DigestSqueeze).
 *
 * @param ctx SHAKE context with a non-NULL state
 * @param[out] out output
 * @param out_len output length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_sha3_squeeze_openssl(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len);

/**
 * OpenSSL implementation of pqh_sha3_release(): frees the context, whose state is cleansed.
 *
 * @param ctx context with a non-NULL state
 */
PQH_INTERNAL void pqh_sha3_release_openssl(pqh_sha3_ctx *ctx);

#endif /* PQH_SHA3_H */
