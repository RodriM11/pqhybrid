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

/**
 * Creates an object for a signature algorithm, selected by name.
 *
 * @param method_name algorithm name, as listed by PQH_SIG_alg_identifier()
 * @return A new object, to be freed with PQH_SIG_free(); NULL if the name is NULL, unknown or not
 *         enabled in this build, if the library is not initialised, or if memory is exhausted.
 */
PQH_API PQH_SIG *PQH_SIG_new(const char *method_name);

/**
 * Frees an object returned by PQH_SIG_new().
 *
 * @param sig the object; NULL is a no-op
 */
PQH_API void PQH_SIG_free(PQH_SIG *sig);

/**
 * Generates a key pair.
 *
 * @param sig algorithm
 * @param[out] pk public key, length_public_key bytes
 * @param[out] sk secret key, length_secret_key bytes; cleansed on failure
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument; PQH_ERROR if generation fails.
 */
PQH_API PQH_STATUS PQH_SIG_keypair(const PQH_SIG *sig, uint8_t *pk, uint8_t *sk);

/**
 * Signs a message under a context string.
 *
 * A context of length 0 means no context. A non-empty context is rejected with
 * PQH_ERR_UNSUPPORTED by algorithms without context support (length_ctx_str_max == 0). On any
 * failure no signature is produced: *signature_len is 0 and the signature buffer is cleansed.
 *
 * @param sig algorithm
 * @param[out] signature signature, at most length_signature bytes
 * @param[out] signature_len actual signature length
 * @param msg message; may be NULL if msg_len is 0
 * @param msg_len message length
 * @param ctx context string; may be NULL if ctx_len is 0
 * @param ctx_len context length, at most length_ctx_str_max
 * @param sk secret key, length_secret_key bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument or a context that is too long;
 *         PQH_ERR_UNSUPPORTED for a context the algorithm cannot take; PQH_ERROR if signing
 *         fails.
 */
PQH_API PQH_STATUS PQH_SIG_sign(const PQH_SIG *sig, uint8_t *signature, size_t *signature_len,
                                const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                size_t ctx_len, const uint8_t *sk);

/**
 * Verifies a signature on a message under a context string. Context rules as for PQH_SIG_sign().
 *
 * @param sig algorithm
 * @param msg message; may be NULL if msg_len is 0
 * @param msg_len message length
 * @param signature signature to verify
 * @param signature_len its length; outside [1, length_signature] it fails to verify
 * @param ctx context string; may be NULL if ctx_len is 0
 * @param ctx_len context length
 * @param pk signer's public key, length_public_key bytes
 * @return PQH_SUCCESS only for a valid signature; PQH_ERR_VERIFY for an invalid one;
 *         PQH_ERR_INVALID_ARG or PQH_ERR_UNSUPPORTED as for PQH_SIG_sign(); PQH_ERROR for an
 *         internal failure.
 */
PQH_API PQH_STATUS PQH_SIG_verify(const PQH_SIG *sig, const uint8_t *msg, size_t msg_len,
                                  const uint8_t *signature, size_t signature_len,
                                  const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);

/**
 * Number of signature algorithms enabled in this build.
 *
 * @return The count; PQH_SIG_alg_identifier() accepts indices below it.
 */
PQH_API size_t PQH_SIG_alg_count(void);

/**
 * Name of an enabled signature algorithm.
 *
 * @param i index, below PQH_SIG_alg_count()
 * @return The name (static string), or NULL if i is out of range.
 */
PQH_API const char *PQH_SIG_alg_identifier(size_t i);

/**
 * Whether a signature algorithm is enabled in this build.
 *
 * @param method_name algorithm name; NULL gives 0
 * @return 1 if enabled, 0 otherwise.
 */
PQH_API int PQH_SIG_alg_is_enabled(const char *method_name);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_SIG_H */
