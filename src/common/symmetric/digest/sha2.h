/* SPDX-License-Identifier: Apache-2.0 */

/* SHA-256, SHA-384 and SHA-512 (FIPS 180-4), one-shot and incremental (docs/DESIGN.md,
 * section 8). Internal; not installed. Return values as described in digest.h. */

#ifndef PQH_SHA2_H
#define PQH_SHA2_H

#include "../../internal.h"

/* One-shot SHA-256, SHA-384 and SHA-512: out = hash(in). */
PQH_INTERNAL PQH_STATUS pqh_sha256(uint8_t out[32], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha384(uint8_t out[48], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha512(uint8_t out[64], const uint8_t *in, size_t len);

/* Incremental hashing. The state is owned by the backend selected in the build (OpenSSL: an
 * EVP_MD_CTX). After a successful init, the context must end with pqh_sha2_final() or
 * pqh_sha2_release(), which free it; both are no-ops on a released context. */
typedef struct {
    void *state;
    size_t out_len;
} pqh_sha2_ctx;

/* Start, absorb, finish or abandon an incremental hash. */
PQH_INTERNAL PQH_STATUS pqh_sha256_init(pqh_sha2_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha384_init(pqh_sha2_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha512_init(pqh_sha2_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha2_update(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len);
/* Writes ctx->out_len bytes and releases the context, also on failure. */
PQH_INTERNAL PQH_STATUS pqh_sha2_final(pqh_sha2_ctx *ctx, uint8_t *out);
PQH_INTERNAL void pqh_sha2_release(pqh_sha2_ctx *ctx);

/* Backend implementations, selected by sha2.c. */
PQH_INTERNAL PQH_STATUS pqh_sha2_oneshot_openssl(int variant, uint8_t *out, const uint8_t *in,
                                                 size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha2_init_openssl(pqh_sha2_ctx *ctx, int variant);
PQH_INTERNAL PQH_STATUS pqh_sha2_update_openssl(pqh_sha2_ctx *ctx, const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha2_final_openssl(pqh_sha2_ctx *ctx, uint8_t *out);
PQH_INTERNAL void pqh_sha2_release_openssl(pqh_sha2_ctx *ctx);

/* variant argument of the backend functions */
#define PQH_SHA2_256 0
#define PQH_SHA2_384 1
#define PQH_SHA2_512 2

#endif /* PQH_SHA2_H */
