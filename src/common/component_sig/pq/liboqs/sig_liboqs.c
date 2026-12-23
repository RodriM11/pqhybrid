/* SPDX-License-Identifier: Apache-2.0 */

/* Signature operations shared by ML-DSA and SLH-DSA through liboqs; see sig_liboqs.h. */

#include "sig_liboqs.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

/* Passed to liboqs instead of NULL for an empty message, or an empty context of an algorithm with
 * context strings. */
static const uint8_t empty = 0;

/**
 * The context pointer liboqs expects.
 *
 * @param s liboqs's functions
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @return ctx if non-empty; for an empty one, a pointer to an empty string for an algorithm with
 *         context strings, NULL otherwise.
 */
static const uint8_t *ctx_arg(const LIBOQS_SIG *s, const uint8_t *ctx, size_t ctxlen) {
    if (ctxlen > 0) {
        return ctx;
    }
    return s->ctx_str ? &empty : NULL;
}

PQH_STATUS pqh_liboqs_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st = s->keypair(pk, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "keypair", st);
}

PQH_STATUS pqh_liboqs_sig_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                               size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st =
        s->sign(sig, sig_len, mlen > 0 ? m : &empty, mlen, ctx_arg(s, ctx, ctxlen), ctxlen, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "sign", st);
}

PQH_STATUS pqh_liboqs_sig_verify(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                                 size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                                 const uint8_t *pk) {
    const LIBOQS_SIG *s = h;

    return s->verify(mlen > 0 ? m : &empty, mlen, sig, sig_len, ctx_arg(s, ctx, ctxlen), ctxlen,
                     pk) == OQS_SUCCESS
               ? PQH_SUCCESS
               : PQH_ERR_VERIFY;
}

#else
typedef int pqh_sig_liboqs_empty; /* ISO C forbids an empty translation unit */
#endif
