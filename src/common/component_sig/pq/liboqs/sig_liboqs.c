/* SPDX-License-Identifier: Apache-2.0 */

/* Signature components through liboqs >= 0.17.0 (docs/DESIGN.md, sections 7.2 and 7.4):
 * ML-DSA-44/65/87 (FIPS 204, pure ML-DSA), with context strings
 * (OQS_SIG_ml_dsa_*_sign_with_ctx_str) and no seed key generation (liboqs 0.17.0 has none for
 * ML-DSA). liboqs's per-algorithm functions are called directly. Compiled when liboqs is the PQ
 * backend, or for the interop tests (PQH_INTEROP_PQ); an entry exists only if the installed liboqs
 * enables the algorithm. */

#include "../../../backend/liboqs_helpers.h"
#include "../../component_sig.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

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

/* Passed to liboqs instead of NULL for an empty message or context. */
PQH_MAYBE_UNUSED static const uint8_t empty = 0;

/**
 * Generates a key pair.
 *
 * @param h liboqs's functions (LIBOQS_SIG)
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails.
 */
PQH_MAYBE_UNUSED static PQH_STATUS oqs_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st = s->keypair(pk, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "keypair", st);
}

/**
 * Signs a message under a context string.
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
PQH_MAYBE_UNUSED static PQH_STATUS oqs_sig_sign(const void *h, uint8_t *sig, size_t *sig_len,
                                                const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                                size_t ctxlen, const uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st =
        s->sign(sig, sig_len, mlen > 0 ? m : &empty, mlen, ctxlen > 0 ? ctx : &empty, ctxlen, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "sign", st);
}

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
PQH_MAYBE_UNUSED static PQH_STATUS oqs_sig_verify(const void *h, const uint8_t *m, size_t mlen,
                                                  const uint8_t *sig, size_t sig_len,
                                                  const uint8_t *ctx, size_t ctxlen,
                                                  const uint8_t *pk) {
    const LIBOQS_SIG *s = h;

    return s->verify(mlen > 0 ? m : &empty, mlen, sig, sig_len, ctxlen > 0 ? ctx : &empty, ctxlen,
                     pk) == OQS_SUCCESS
               ? PQH_SUCCESS
               : PQH_ERR_VERIFY;
}

/* One entry per component: in the build (or for interop) and enabled in the installed liboqs. */
/* The sizes liboqs reports are those of components.def (docs/DESIGN.md, section 15.2). */
#define PQH_LIBOQS_SIG_SIZES(id, oqs)                                                              \
    _Static_assert(OQS_SIG_##oqs##_length_public_key == PQH_COMP_PK_LEN_##id &&                    \
                       OQS_SIG_##oqs##_length_secret_key == PQH_COMP_SK_LEN_##id &&                \
                       OQS_SIG_##oqs##_length_signature == PQH_COMP_SIG_MAX_LEN_##id,              \
                   "liboqs sizes of " #id " differ from components.def");

#define PQH_LIBOQS_SIG(oqs, text)                                                                  \
    static const LIBOQS_SIG oqs_##oqs = {                                                          \
        text,                                                                                      \
        OQS_SIG_##oqs##_keypair,                                                                   \
        OQS_SIG_##oqs##_sign_with_ctx_str,                                                         \
        OQS_SIG_##oqs##_verify_with_ctx_str,                                                       \
    };                                                                                             \
    PQH_INTERNAL extern const PQH_COMP_SIG_IMPL pqh_pq_liboqs_##oqs;                               \
    const PQH_COMP_SIG_IMPL pqh_pq_liboqs_##oqs = {                                                \
        oqs_sig_keypair, NULL, oqs_sig_sign, oqs_sig_verify, &oqs_##oqs,                           \
    };

#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_44)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_44)
PQH_LIBOQS_SIG(ml_dsa_44, "ML-DSA-44")
PQH_LIBOQS_SIG_SIZES(ML_DSA_44, ml_dsa_44)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_65)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_65)
PQH_LIBOQS_SIG(ml_dsa_65, "ML-DSA-65")
PQH_LIBOQS_SIG_SIZES(ML_DSA_65, ml_dsa_65)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_87)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_87)
PQH_LIBOQS_SIG(ml_dsa_87, "ML-DSA-87")
PQH_LIBOQS_SIG_SIZES(ML_DSA_87, ml_dsa_87)
#endif

#else
typedef int pqh_sig_liboqs_empty; /* ISO C forbids an empty translation unit */
#endif
