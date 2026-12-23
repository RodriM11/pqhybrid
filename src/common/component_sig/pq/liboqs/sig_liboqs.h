/* SPDX-License-Identifier: Apache-2.0 */

/* Signature components through liboqs >= 0.17.0 (docs/DESIGN.md, sections 7.2 and 7.4): the
 * operations shared by every liboqs signature and the macro defining a component's entry, both
 * used by sig_liboqs.c. liboqs's per-algorithm functions are called directly, with context
 * strings (OQS_SIG_*_sign_with_ctx_str); liboqs 0.17.0 has no seed key generation for any of
 * them. Internal; compiled when liboqs is the PQ backend or for the interop tests
 * (PQH_BUILD_PQ_LIBOQS). */

#ifndef PQH_SIG_LIBOQS_H
#define PQH_SIG_LIBOQS_H

#include "../../../backend/liboqs_helpers.h"
#include "../../component_sig.h"

/* liboqs's functions for one signature algorithm. */
typedef struct {
    const char *name;
    OQS_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    OQS_STATUS (*sign)(uint8_t *sig, size_t *sig_len, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    OQS_STATUS (*verify)(const uint8_t *m, size_t mlen, const uint8_t *sig, size_t sig_len,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    /* clang-format on */
} LIBOQS_SIG;

/* The sizes liboqs reports are those of components.def (docs/DESIGN.md, section 15.2). */
#define PQH_LIBOQS_SIG_SIZES(id, oqs)                                                              \
    _Static_assert(OQS_SIG_##oqs##_length_public_key == PQH_COMP_PK_LEN_##id &&                    \
                       OQS_SIG_##oqs##_length_secret_key == PQH_COMP_SK_LEN_##id &&                \
                       OQS_SIG_##oqs##_length_signature == PQH_COMP_SIG_MAX_LEN_##id,              \
                   "liboqs sizes of " #id " differ from components.def");

/* Defines the entry pqh_pq_liboqs_<lower> of component <id>, implemented by liboqs's
 * OQS_SIG_<oqs>_* functions, without seed key generation, and checks its sizes. */
#define PQH_LIBOQS_SIG(id, lower, oqs, text)                                                       \
    PQH_LIBOQS_SIG_SIZES(id, oqs)                                                                  \
    static const LIBOQS_SIG oqs_##oqs = {                                                          \
        text,                                                                                      \
        OQS_SIG_##oqs##_keypair,                                                                   \
        OQS_SIG_##oqs##_sign_with_ctx_str,                                                         \
        OQS_SIG_##oqs##_verify_with_ctx_str,                                                       \
    };                                                                                             \
    PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_##lower;                             \
    const PQH_COMP_SIG_IMPL pqh_pq_liboqs_##lower =                                                \
        {                                                                                          \
            pqh_liboqs_sig_keypair, NULL,       NULL, pqh_liboqs_sig_sign,                         \
            pqh_liboqs_sig_verify,  &oqs_##oqs,                                                    \
    };

/**
 * Generates a key pair.
 *
 * @param h liboqs's functions (LIBOQS_SIG)
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails.
 */
PQH_INTERNAL PQH_STATUS pqh_liboqs_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk);

/**
 * Signs a message under a context string; an empty context is given to liboqs as NULL.
 *
 * @param h liboqs's functions (LIBOQS_SIG)
 * @param[out] sig signature
 * @param[in,out] sig_len capacity of sig on entry, signature length on return
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length (at most 255)
 * @param sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails (including a too long context).
 */
PQH_INTERNAL PQH_STATUS pqh_liboqs_sig_sign(const void *h, uint8_t *sig, size_t *sig_len,
                                            const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                            size_t ctxlen, const uint8_t *sk);

/**
 * Verifies a signature under a context string. liboqs does not distinguish an invalid signature
 * from an internal failure; both give PQH_ERR_VERIFY.
 *
 * @param h liboqs's functions (LIBOQS_SIG)
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param sig signature
 * @param sig_len signature length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @param pk public key
 * @return PQH_SUCCESS for a valid signature, PQH_ERR_VERIFY otherwise.
 */
PQH_INTERNAL PQH_STATUS pqh_liboqs_sig_verify(const void *h, const uint8_t *m, size_t mlen,
                                              const uint8_t *sig, size_t sig_len,
                                              const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);

#endif /* PQH_SIG_LIBOQS_H */
