/* SPDX-License-Identifier: Apache-2.0 */

/* SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), one-shot and incremental
 * (docs/DESIGN.md, section 8). Internal; not installed. Return values as described in
 * digest.h. */

#ifndef PQH_SHA3_H
#define PQH_SHA3_H

#include "../../internal.h"

/* One-shot SHA3-256/384/512 (out = hash(in)) and SHAKE128/256 (out_len bytes of output). */
PQH_INTERNAL PQH_STATUS pqh_sha3_256(uint8_t out[32], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_384(uint8_t out[48], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_512(uint8_t out[64], const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t len);

/* Incremental hashing, as pqh_sha2_ctx (sha2.h). For SHA3-256/384/512, absorb with
 * pqh_sha3_update() and end with pqh_sha3_final(). For SHAKE, absorb, then call
 * pqh_shake_squeeze() as many times as needed (no more absorbing after the first squeeze), and
 * end with pqh_sha3_release(). */
typedef struct {
    void *state;
    size_t out_len; /* 0 for SHAKE */
} pqh_sha3_ctx;

/* Start an incremental SHA-3 hash or SHAKE computation; absorb; finish, squeeze or abandon. */
PQH_INTERNAL PQH_STATUS pqh_sha3_256_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha3_384_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha3_512_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_shake128_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_shake256_init(pqh_sha3_ctx *ctx);
PQH_INTERNAL PQH_STATUS pqh_sha3_update(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len);
/* SHA3-256/384/512 only: writes ctx->out_len bytes and releases the context, also on failure. */
PQH_INTERNAL PQH_STATUS pqh_sha3_final(pqh_sha3_ctx *ctx, uint8_t *out);
/* SHAKE only: the next out_len bytes of output. */
PQH_INTERNAL PQH_STATUS pqh_shake_squeeze(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len);
PQH_INTERNAL void pqh_sha3_release(pqh_sha3_ctx *ctx);

/* Backend implementations, selected by sha3.c. */
#define PQH_SHA3_V_256      0
#define PQH_SHA3_V_384      1
#define PQH_SHA3_V_512      2
#define PQH_SHA3_V_SHAKE128 3
#define PQH_SHA3_V_SHAKE256 4

/* OpenSSL implementations of the functions above (variant: PQH_SHA3_V_*). */
PQH_INTERNAL PQH_STATUS pqh_sha3_oneshot_openssl(int variant, uint8_t *out, size_t out_len,
                                                 const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_init_openssl(pqh_sha3_ctx *ctx, int variant);
PQH_INTERNAL PQH_STATUS pqh_sha3_update_openssl(pqh_sha3_ctx *ctx, const uint8_t *in, size_t len);
PQH_INTERNAL PQH_STATUS pqh_sha3_final_openssl(pqh_sha3_ctx *ctx, uint8_t *out);
PQH_INTERNAL PQH_STATUS pqh_sha3_squeeze_openssl(pqh_sha3_ctx *ctx, uint8_t *out, size_t out_len);
PQH_INTERNAL void pqh_sha3_release_openssl(pqh_sha3_ctx *ctx);

#endif /* PQH_SHA3_H */
