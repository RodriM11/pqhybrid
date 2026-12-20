/* SPDX-License-Identifier: Apache-2.0 */

/**
 * @file sig.h
 * @brief Hybrid signature API. Algorithms are selected by name at runtime; no identifier in this
 * API names an algorithm.
 */

#ifndef PQHYBRID_SIG_H
#define PQHYBRID_SIG_H

#include <pqhybrid/common.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A hybrid signature algorithm. Obtained from PQH_SIG_new() and immutable afterwards. */
typedef struct PQH_SIG {
    const char *method_name;  /**< Algorithm name, as defined by its specification */
    const char *construction; /**< Construction implementing it, e.g. "lamps_composite_sig" */
    const char *spec;         /**< Defining document */
    const char *spec_version; /**< Pinned version of the defining document */
    int standard;             /**< 1: outputs defined by the spec; 0: defined by pqhybrid */

    size_t length_public_key;
    size_t length_secret_key;
    size_t length_signature;   /**< Maximum; the actual length is returned by PQH_SIG_sign() */
    size_t length_ctx_str_max; /**< Maximum context string length; 0: contexts not supported */

    /** Implementation (internal functions). Applications call the PQH_SIG_* functions. */
    PQH_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    PQH_STATUS (*sign)(uint8_t *sig, size_t *sig_len, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    PQH_STATUS (*verify)(const uint8_t *m, size_t mlen, const uint8_t *sig, size_t sig_len,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    /* clang-format on */
} PQH_SIG;

/** Returns a new object for the named algorithm, or NULL if unknown, not enabled in this build,
 *  or if the library is not initialised. */
PQH_API PQH_SIG *PQH_SIG_new(const char *method_name);

/** Frees an object returned by PQH_SIG_new(). NULL is a no-op. */
PQH_API void PQH_SIG_free(PQH_SIG *sig);

/** Generates a key pair. pk and sk must hold length_public_key and length_secret_key bytes. */
PQH_API PQH_STATUS PQH_SIG_keypair(const PQH_SIG *sig, uint8_t *pk, uint8_t *sk);

/**
 * Signs msg with sk under the context string ctx. signature must hold length_signature bytes;
 * the actual length is stored in *signature_len.
 *
 * ctx_len == 0 means no context (ctx may then be NULL). A non-empty context is rejected with
 * PQH_ERR_UNSUPPORTED by algorithms that do not support contexts, and with PQH_ERR_INVALID_ARG
 * if longer than length_ctx_str_max or if ctx is NULL. On any failure, no signature is
 * produced: *signature_len is 0 and the signature buffer is cleansed.
 */
PQH_API PQH_STATUS PQH_SIG_sign(const PQH_SIG *sig, uint8_t *signature, size_t *signature_len,
                                const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                size_t ctx_len, const uint8_t *sk);

/**
 * Verifies signature on msg under the context string ctx with pk. Context rules as for
 * PQH_SIG_sign(). Returns PQH_SUCCESS only for a valid signature.
 */
PQH_API PQH_STATUS PQH_SIG_verify(const PQH_SIG *sig, const uint8_t *msg, size_t msg_len,
                                  const uint8_t *signature, size_t signature_len,
                                  const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);

/** Number of signature algorithms enabled in this build. */
PQH_API size_t PQH_SIG_alg_count(void);

/** Name of the i-th enabled signature algorithm, or NULL if i >= PQH_SIG_alg_count(). */
PQH_API const char *PQH_SIG_alg_identifier(size_t i);

/** 1 if the named algorithm is enabled in this build, 0 otherwise. */
PQH_API int PQH_SIG_alg_is_enabled(const char *method_name);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_SIG_H */
