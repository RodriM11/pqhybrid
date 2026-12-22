/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners for raw-secret KEM algorithms (docs/DESIGN.md, section 6.4): derive a 32-byte key
 * from the concatenated component secrets K1 || ... || Kn and ciphertexts c1 || ... || cn, both
 * in the algorithm's wire order, and a domain separator, following NIST SP 800-227, section 4.6
 * (SP 800-56C key derivation, with the ciphertexts bound). Internal; not installed.
 *
 * Two types: a method (PQH_KEY_COMBINER_METHOD), static and shared, and a combiner
 * (PQH_KEY_COMBINER), one per PQH_KEM object, holding the method and its parameters: the raw
 * secret's length and the domain separator. */

#ifndef PQH_KEY_COMBINERS_H
#define PQH_KEY_COMBINERS_H

#include "../kem_internal.h"

typedef struct {
    const char *name;          /* e.g. "SHA3-256-CT" */
    size_t out_len;            /* combined shared secret length */
    size_t max_domain_sep_len; /* longest domain separator the method accepts */
    /**
     * Derives the combined key.
     *
     * @param[out] out combined key, out_len bytes; cleansed on failure
     * @param raw_ss K1 || ... || Kn
     * @param raw_ss_len its length
     * @param ct c1 || ... || cn
     * @param ct_len its length
     * @param domain_sep domain separator
     * @param domain_sep_len its length, at most max_domain_sep_len
     * @return PQH_SUCCESS, or PQH_ERROR if the symmetric layer fails.
     */
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    PQH_STATUS (*derive)(uint8_t *out, const uint8_t *raw_ss, size_t raw_ss_len,
                         const uint8_t *ct, size_t ct_len, const uint8_t *domain_sep,
                         size_t domain_sep_len);
    /* clang-format on */
} PQH_KEY_COMBINER_METHOD;

/* A combiner of one PQH_KEM object, allocated in one block with its domain separator. */
typedef struct PQH_KEY_COMBINER {
    const PQH_KEY_COMBINER_METHOD *method;
    size_t raw_ss_len;     /* length of the algorithm's raw secret, K1 || ... || Kn */
    size_t domain_sep_len; /* length of domain_sep */
    uint8_t domain_sep[];  /* the domain separator */
} PQH_KEY_COMBINER;

/* The methods, in the order of PQH_KEM_combiner_identifier(). */
PQH_INTERNAL extern const PQH_KEY_COMBINER_METHOD *const pqh_key_combiner_methods[];
PQH_INTERNAL extern const size_t pqh_key_combiner_method_count;

/**
 * Looks a method up by name.
 *
 * @param name method name, e.g. "SHA3-256-CT"; may be NULL
 * @return The method, or NULL if the name is NULL or unknown.
 */
PQH_INTERNAL const PQH_KEY_COMBINER_METHOD *pqh_key_combiner_method_find(const char *name);

/**
 * Creates the combiner of one algorithm.
 *
 * @param method the method
 * @param alg_name the algorithm's name, for the default domain separator
 * @param raw_ss_len length of the algorithm's raw secret
 * @param domain_sep domain separator, copied; NULL selects the default,
 *        "pqhybrid:" || alg_name || ":" || method name
 * @param domain_sep_len its length (ignored when domain_sep is NULL)
 * @return The combiner, to be freed with pqh_key_combiner_free(); NULL if the domain separator is
 *         longer than the method accepts or memory is exhausted (both logged).
 */
PQH_INTERNAL PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method,
                                                    const char *alg_name, size_t raw_ss_len,
                                                    const uint8_t *domain_sep,
                                                    size_t domain_sep_len);

/**
 * Frees a combiner. No-op for NULL.
 *
 * @param combiner the combiner
 */
PQH_INTERNAL void pqh_key_combiner_free(PQH_KEY_COMBINER *combiner);

/**
 * Derives the combined key with the combiner's method and parameters.
 *
 * @param combiner the combiner
 * @param[out] out combined key, combiner->method->out_len bytes; cleansed on failure
 * @param raw_ss the raw secret, combiner->raw_ss_len bytes
 * @param ct the ciphertext
 * @param ct_len its length
 * @return PQH_SUCCESS, or PQH_ERROR if the symmetric layer fails.
 */
PQH_INTERNAL PQH_STATUS pqh_key_combiner_derive(const PQH_KEY_COMBINER *combiner, uint8_t *out,
                                                const uint8_t *raw_ss, const uint8_t *ct,
                                                size_t ct_len);

#endif /* PQH_KEY_COMBINERS_H */
