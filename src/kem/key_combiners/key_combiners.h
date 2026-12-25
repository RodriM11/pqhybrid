/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners for raw-secret KEM algorithms (docs/DESIGN.md, section 6.4): derive a 32-byte key
 * from the component secrets K1 || ... || Kn and ciphertexts c1 || ... || cn, both in the
 * algorithm's wire order, and a domain separator. Two families: SP 800-56C key derivation over
 * the concatenations (NIST SP 800-227, section 4.6), and the PRF-then-XOR core functions of
 * Giacon, Heuer and Poettering, "KEM Combiners" (PKC 2018, eprint 2018/024), which apply one PRF
 * per component secret. Internal; not installed.
 *
 * Two types: a method (PQH_KEY_COMBINER_METHOD), static and shared, and a combiner
 * (PQH_KEY_COMBINER), one per PQH_KEM object, holding the method and its parameters: the
 * component lengths and the domain separator, which every method reads from it. */

#ifndef PQH_KEY_COMBINERS_H
#define PQH_KEY_COMBINERS_H

#include "../kem_internal.h"

#include "common/layout.h"

struct PQH_KEY_COMBINER;

typedef struct {
    const char *name;          /* e.g. "SHA3-256-CT" */
    size_t out_len;            /* combined shared secret length */
    size_t max_domain_sep_len; /* longest domain separator the method accepts */
    /**
     * Derives the combined key.
     *
     * @param[out] out combined key, out_len bytes; cleansed on failure
     * @param c the combiner: its lengths and domain separator
     * @param raw_ss K1 || ... || Kn, c->raw_ss_len bytes
     * @param ct c1 || ... || cn, c->ct_len bytes
     * @return PQH_SUCCESS, or PQH_ERROR if the symmetric layer fails.
     */
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    PQH_STATUS (*derive)(uint8_t *out, const struct PQH_KEY_COMBINER *c, const uint8_t *raw_ss,
                         const uint8_t *ct);
    /* clang-format on */
} PQH_KEY_COMBINER_METHOD;

/* A combiner of one PQH_KEM object, allocated in one block with its domain separator. The
 * component lengths come from the algorithm's secret and ciphertext layouts, in wire order. */
typedef struct PQH_KEY_COMBINER {
    const PQH_KEY_COMBINER_METHOD *method;
    size_t n;                                 /* number of components */
    size_t ss_part_len[PQH_LAYOUT_MAX_PARTS]; /* length of each Ki */
    size_t ct_part_len[PQH_LAYOUT_MAX_PARTS]; /* length of each ci */
    size_t raw_ss_len;                        /* length of K1 || ... || Kn */
    size_t ct_len;                            /* length of c1 || ... || cn */
    size_t domain_sep_len;                    /* length of domain_sep */
    uint8_t domain_sep[];                     /* the domain separator */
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
 * @param alg_name the algorithm's name, for its layouts and the default domain separator
 * @param raw_ss_len length of the algorithm's raw secret
 * @param domain_sep domain separator, copied; NULL selects the default,
 *        "pqhybrid:" || alg_name || ":" || method name
 * @param domain_sep_len its length (ignored when domain_sep is NULL)
 * @return The combiner, to be freed with pqh_key_combiner_free(); NULL if the domain separator is
 *         longer than the method accepts, the algorithm's secret and ciphertext layouts do not
 *         give one fixed-length part per component adding up to raw_ss_len, or memory is
 *         exhausted (all logged).
 */
PQH_INTERNAL PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method,
                                                    const char *alg_name, size_t raw_ss_len,
                                                    const uint8_t *domain_sep,
                                                    size_t domain_sep_len);

/**
 * Creates a combiner from component lengths given directly, for an input that is not an
 * algorithm's (the known-answer tests); pqh_key_combiner_new() reads them from the layouts.
 *
 * @param method the method
 * @param n number of components, 1 to PQH_LAYOUT_MAX_PARTS
 * @param ss_part_len length of each Ki, n entries
 * @param ct_part_len length of each ci, n entries
 * @param domain_sep domain separator, copied; NULL leaves its domain_sep_len bytes for the
 *        caller to fill
 * @param domain_sep_len its length
 * @return The combiner, to be freed with pqh_key_combiner_free(); NULL if n is out of range, the
 *         domain separator is longer than the method accepts, or memory is exhausted (all
 *         logged).
 */
PQH_INTERNAL PQH_KEY_COMBINER *
pqh_key_combiner_new_with_lengths(const PQH_KEY_COMBINER_METHOD *method, size_t n,
                                  const size_t *ss_part_len, const size_t *ct_part_len,
                                  const uint8_t *domain_sep, size_t domain_sep_len);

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
 * @param ct the ciphertext, combiner->ct_len bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the symmetric layer fails.
 */
PQH_INTERNAL PQH_STATUS pqh_key_combiner_derive(const PQH_KEY_COMBINER *combiner, uint8_t *out,
                                                const uint8_t *raw_ss, const uint8_t *ct);

#endif /* PQH_KEY_COMBINERS_H */
