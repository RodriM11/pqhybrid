/* SPDX-License-Identifier: Apache-2.0 */

/* Key combiners for raw-secret KEM algorithms (docs/DESIGN.md, section 6.4): derive a 32-byte key
 * from the concatenated component secrets K1 || ... || Kn and ciphertexts c1 || ... || cn, both
 * in the algorithm's wire order, and a domain separator, following NIST SP 800-227, section 4.6
 * (SP 800-56C key derivation, with the ciphertexts bound). Internal; not installed. */

#ifndef PQH_KEY_COMBINERS_H
#define PQH_KEY_COMBINERS_H

#include "../kem_internal.h"

typedef struct PQH_KEY_COMBINER {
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
} PQH_KEY_COMBINER;

/* The combiners, in the order of PQH_KEM_combiner_identifier(). */
PQH_INTERNAL extern const PQH_KEY_COMBINER *const pqh_key_combiners[];
PQH_INTERNAL extern const size_t pqh_key_combiner_count;

/**
 * Looks a combiner up by name.
 *
 * @param name combiner name, e.g. "SHA3-256-CT"; may be NULL
 * @return The combiner, or NULL if the name is NULL or unknown.
 */
PQH_INTERNAL const PQH_KEY_COMBINER *pqh_key_combiner_find(const char *name);

#endif /* PQH_KEY_COMBINERS_H */
