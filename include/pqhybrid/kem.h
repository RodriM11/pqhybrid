/* SPDX-License-Identifier: Apache-2.0 */

/**
 * @file kem.h
 * @brief Hybrid KEM API. Algorithms are selected by name at runtime; no identifier in this API
 * names an algorithm.
 */

#ifndef PQHYBRID_KEM_H
#define PQHYBRID_KEM_H

#include <pqhybrid/common.h>

#ifdef __cplusplus
extern "C" {
#endif

struct PQH_KEY_COMBINER;

/** A hybrid KEM algorithm. Obtained from PQH_KEM_new() or PQH_KEM_new_with_combiner() and
 * immutable afterwards. */
typedef struct PQH_KEM {
    const char *method_name;  /**< Algorithm name, as defined by its specification */
    const char *construction; /**< Construction implementing it, e.g. "xwing" */
    const char *spec;         /**< Defining document */
    const char *spec_version; /**< Pinned version of the defining document */
    int standard;             /**< 1: outputs defined by the spec; 0: defined by pqhybrid */
    int raw_shared_secret;    /**< 1: the shared secret is a raw concatenation for a protocol
                                   key schedule (the spec defines no combiner); 0 with a key
                                   combiner active */
    const char *combiner;     /**< Key combiner applied (PQH_KEM_new_with_combiner()), or NULL */

    size_t length_public_key;
    size_t length_secret_key;
    size_t length_ciphertext;
    size_t length_shared_secret;

    /** Implementation (internal functions). Applications call the PQH_KEM_* functions. */
    PQH_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

    /* Private: the active key combiner, a copy of its domain separator and the length of the raw
     * secret it combines (NULL, NULL, 0, 0 without a combiner). */
    const struct PQH_KEY_COMBINER *key_combiner;
    uint8_t *domain_sep;
    size_t domain_sep_len;
    size_t length_raw_shared_secret;
} PQH_KEM;

/**
 * Creates an object for a KEM algorithm, selected by name.
 *
 * @param method_name algorithm name, as listed by PQH_KEM_alg_identifier()
 * @return A new object, to be freed with PQH_KEM_free(); NULL if the name is NULL, unknown or not
 *         enabled in this build, if the library is not initialised, or if memory is exhausted.
 */
PQH_API PQH_KEM *PQH_KEM_new(const char *method_name);

/**
 * Creates an object for a raw-secret KEM algorithm (raw_shared_secret = 1, e.g. the TLS hybrid
 * groups) with a key combiner: encaps and decaps then output a key derived from the component
 * secrets and ciphertexts (docs/DESIGN.md, section 6.4). The object reports raw_shared_secret = 0,
 * standard = 0, the combiner's name in combiner and its output length in length_shared_secret.
 * Use it outside the protocol the algorithm was defined for (TLS 1.3 binds the transcript in its
 * own key schedule).
 *
 * @param method_name algorithm name, as listed by PQH_KEM_alg_identifier()
 * @param combiner_name combiner, as listed by PQH_KEM_combiner_identifier()
 * @param domain_sep domain separator, copied into the object; NULL selects the default,
 *        "pqhybrid:" || method_name || ":" || combiner_name
 * @param domain_sep_len its length (ignored when domain_sep is NULL); at most 512 bytes for
 *        KMAC256-CT
 * @return A new object, to be freed with PQH_KEM_free(); NULL if an argument is NULL or unknown,
 *         the algorithm is not enabled or defines its own combiner, the domain separator is too
 *         long for the combiner, the library is not initialised, or memory is exhausted.
 */
PQH_API PQH_KEM *PQH_KEM_new_with_combiner(const char *method_name, const char *combiner_name,
                                           const uint8_t *domain_sep, size_t domain_sep_len);

/**
 * Number of key combiners available to PQH_KEM_new_with_combiner().
 *
 * @return The count; PQH_KEM_combiner_identifier() accepts indices below it.
 */
PQH_API size_t PQH_KEM_combiner_count(void);

/**
 * Name of a key combiner.
 *
 * @param i index, below PQH_KEM_combiner_count()
 * @return The name (static string), e.g. "SHA3-256-CT", or NULL if i is out of range.
 */
PQH_API const char *PQH_KEM_combiner_identifier(size_t i);

/**
 * Frees an object returned by PQH_KEM_new() or PQH_KEM_new_with_combiner(); a domain separator
 * copy is cleansed and freed.
 *
 * @param kem the object; NULL is a no-op
 */
PQH_API void PQH_KEM_free(PQH_KEM *kem);

/**
 * Generates a key pair.
 *
 * @param kem algorithm
 * @param[out] pk public key, length_public_key bytes
 * @param[out] sk secret key, length_secret_key bytes; cleansed on failure
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument; PQH_ERROR if generation fails.
 */
PQH_API PQH_STATUS PQH_KEM_keypair(const PQH_KEM *kem, uint8_t *pk, uint8_t *sk);

/**
 * Encapsulates a fresh shared secret to a public key.
 *
 * @param kem algorithm
 * @param[out] ct ciphertext, length_ciphertext bytes
 * @param[out] ss shared secret, length_shared_secret bytes; cleansed on failure
 * @param pk recipient's public key, length_public_key bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument; PQH_ERROR if encapsulation fails
 *         (including an invalid public key).
 */
PQH_API PQH_STATUS PQH_KEM_encaps(const PQH_KEM *kem, uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates a ciphertext. KEMs with implicit rejection return a pseudorandom shared secret,
 * not an error, for an invalid ciphertext.
 *
 * @param kem algorithm
 * @param[out] ss shared secret, length_shared_secret bytes; cleansed on failure
 * @param ct ciphertext, length_ciphertext bytes
 * @param sk secret key, length_secret_key bytes
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument; PQH_ERROR if decapsulation fails.
 */
PQH_API PQH_STATUS PQH_KEM_decaps(const PQH_KEM *kem, uint8_t *ss, const uint8_t *ct,
                                  const uint8_t *sk);

/**
 * Number of KEM algorithms enabled in this build.
 *
 * @return The count; PQH_KEM_alg_identifier() accepts indices below it.
 */
PQH_API size_t PQH_KEM_alg_count(void);

/**
 * Name of an enabled KEM algorithm.
 *
 * @param i index, below PQH_KEM_alg_count()
 * @return The name (static string), or NULL if i is out of range.
 */
PQH_API const char *PQH_KEM_alg_identifier(size_t i);

/**
 * Whether a KEM algorithm is enabled in this build.
 *
 * @param method_name algorithm name; NULL gives 0
 * @return 1 if enabled, 0 otherwise.
 */
PQH_API int PQH_KEM_alg_is_enabled(const char *method_name);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_KEM_H */
