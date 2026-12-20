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

/** A hybrid KEM algorithm. Obtained from PQH_KEM_new() and immutable afterwards. */
typedef struct PQH_KEM {
    const char *method_name;  /**< Algorithm name, as defined by its specification */
    const char *construction; /**< Construction implementing it, e.g. "xwing" */
    const char *spec;         /**< Defining document */
    const char *spec_version; /**< Pinned version of the defining document */
    int standard;             /**< 1: outputs defined by the spec; 0: defined by pqhybrid */
    int raw_shared_secret;    /**< 1: the shared secret is a raw concatenation for a protocol
                                   key schedule (the spec defines no combiner) */

    size_t length_public_key;
    size_t length_secret_key;
    size_t length_ciphertext;
    size_t length_shared_secret;

    /** Implementation (internal functions). Applications call the PQH_KEM_* functions. */
    PQH_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
} PQH_KEM;

/** Returns a new object for the named algorithm, or NULL if unknown, not enabled in this build,
 *  or if the library is not initialised. */
PQH_API PQH_KEM *PQH_KEM_new(const char *method_name);

/** Frees an object returned by PQH_KEM_new(). NULL is a no-op. */
PQH_API void PQH_KEM_free(PQH_KEM *kem);

/** Generates a key pair. pk and sk must hold length_public_key and length_secret_key bytes. */
PQH_API PQH_STATUS PQH_KEM_keypair(const PQH_KEM *kem, uint8_t *pk, uint8_t *sk);

/** Encapsulates to pk. ct and ss must hold length_ciphertext and length_shared_secret bytes. */
PQH_API PQH_STATUS PQH_KEM_encaps(const PQH_KEM *kem, uint8_t *ct, uint8_t *ss, const uint8_t *pk);

/** Decapsulates ct with sk. ss must hold length_shared_secret bytes. */
PQH_API PQH_STATUS PQH_KEM_decaps(const PQH_KEM *kem, uint8_t *ss, const uint8_t *ct,
                                  const uint8_t *sk);

/** Number of KEM algorithms enabled in this build. */
PQH_API size_t PQH_KEM_alg_count(void);

/** Name of the i-th enabled KEM algorithm, or NULL if i >= PQH_KEM_alg_count(). */
PQH_API const char *PQH_KEM_alg_identifier(size_t i);

/** 1 if the named algorithm is enabled in this build, 0 otherwise. */
PQH_API int PQH_KEM_alg_is_enabled(const char *method_name);

#ifdef __cplusplus
}
#endif

#endif /* PQHYBRID_KEM_H */
