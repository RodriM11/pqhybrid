/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include "kem_internal.h"

#include "common/log.h"
#include "key_combiners/key_combiners.h"

PQH_KEM *pqh_kem_new_from_template(const PQH_KEM *tmpl) {
    PQH_KEM *kem;

    if (tmpl == NULL) {
        return NULL;
    }
    if (!pqh_is_initialized()) {
        pqh_log_warn("kem", "%s: PQH_init() has not been called", tmpl->method_name);
        return NULL;
    }
    kem = malloc(sizeof(*kem));
    if (kem == NULL) {
        pqh_log_error("kem", "%s: out of memory", tmpl->method_name);
        return NULL;
    }
    memcpy(kem, tmpl, sizeof(*kem));
    return kem;
}

PQH_KEM *PQH_KEM_new(const char *method_name) {
    if (method_name == NULL) {
        pqh_log_warn("kem", "NULL algorithm name");
        return NULL;
    }
    for (size_t i = 0; i < pqh_kem_template_count; i++) {
        if (strcmp(pqh_kem_templates[i]->method_name, method_name) == 0) {
            return pqh_kem_new_from_template(pqh_kem_templates[i]);
        }
    }
    /* The name comes from the caller and is not secret, but it is not printed: it may be
     * arbitrary text. */
    pqh_log_warn("kem", "algorithm not found or not enabled in this build");
    return NULL;
}

/**
 * Finds the template of an enabled algorithm.
 *
 * @param method_name algorithm name
 * @return The template, or NULL.
 */
static const PQH_KEM *find_template(const char *method_name) {
    for (size_t i = 0; i < pqh_kem_template_count; i++) {
        if (strcmp(pqh_kem_templates[i]->method_name, method_name) == 0) {
            return pqh_kem_templates[i];
        }
    }
    return NULL;
}

PQH_KEM *PQH_KEM_new_with_combiner(const char *method_name, const char *combiner_name,
                                   const uint8_t *domain_sep, size_t domain_sep_len) {
    const PQH_KEY_COMBINER_METHOD *method = pqh_key_combiner_method_find(combiner_name);
    const PQH_KEM *tmpl;
    PQH_KEY_COMBINER *combiner;
    PQH_KEM *kem;

    if (method_name == NULL || method == NULL) {
        pqh_log_warn("kem", "new_with_combiner: NULL argument or unknown combiner");
        return NULL;
    }
    tmpl = find_template(method_name);
    if (tmpl == NULL) {
        pqh_log_warn("kem", "algorithm not found or not enabled in this build");
        return NULL;
    }
    if (!tmpl->raw_shared_secret) {
        pqh_log_warn("kem", "%s: its specification defines a combiner; no key combiner applies",
                     tmpl->method_name);
        return NULL;
    }
    combiner = pqh_key_combiner_new(method, tmpl->method_name, tmpl->length_shared_secret,
                                    domain_sep, domain_sep_len);
    if (combiner == NULL) {
        return NULL;
    }
    if (combiner->ct_len != tmpl->length_ciphertext) {
        pqh_log_error("kem", "%s: its ciphertext layout does not add up to the ciphertext",
                      tmpl->method_name);
        pqh_key_combiner_free(combiner);
        return NULL;
    }
    kem = pqh_kem_new_from_template(tmpl);
    if (kem == NULL) {
        pqh_key_combiner_free(combiner);
        return NULL;
    }
    kem->key_combiner = combiner;
    kem->combiner = method->name;
    kem->length_shared_secret = method->out_len;
    kem->raw_shared_secret = 0;
    kem->standard = 0;
    return kem;
}

size_t PQH_KEM_combiner_count(void) {
    return pqh_key_combiner_method_count;
}

const char *PQH_KEM_combiner_identifier(size_t i) {
    return i < pqh_key_combiner_method_count ? pqh_key_combiner_methods[i]->name : NULL;
}

void PQH_KEM_free(PQH_KEM *kem) {
    if (kem == NULL) {
        return;
    }
    pqh_key_combiner_free(kem->key_combiner);
    free(kem);
}

PQH_STATUS PQH_KEM_keypair(const PQH_KEM *kem, uint8_t *pk, uint8_t *sk) {
    PQH_STATUS ret;

    if (kem == NULL || pk == NULL || sk == NULL) {
        pqh_log_warn("kem", "keypair: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    ret = kem->keypair(pk, sk);
    if (ret != PQH_SUCCESS) {
        pqh_log_error("kem", "%s: keypair failed (status %d)", kem->method_name, (int)ret);
        PQH_MEM_cleanse(sk, kem->length_secret_key);
    }
    return ret;
}

PQH_STATUS PQH_KEM_encaps(const PQH_KEM *kem, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    PQH_STATUS ret;

    if (kem == NULL || ct == NULL || ss == NULL || pk == NULL) {
        pqh_log_warn("kem", "encaps: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    if (kem->key_combiner == NULL) {
        ret = kem->encaps(ct, ss, pk);
    } else {
        uint8_t raw[PQH_KEM_MAX_LENGTH_SHARED_SECRET + 1];

        ret = kem->encaps(ct, raw, pk);
        if (ret == PQH_SUCCESS) {
            ret = pqh_key_combiner_derive(kem->key_combiner, ss, raw, ct);
        }
        PQH_MEM_cleanse(raw, sizeof(raw));
    }
    if (ret != PQH_SUCCESS) {
        pqh_log_error("kem", "%s: encaps failed (status %d)", kem->method_name, (int)ret);
        PQH_MEM_cleanse(ss, kem->length_shared_secret);
    }
    return ret;
}

PQH_STATUS PQH_KEM_decaps(const PQH_KEM *kem, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    PQH_STATUS ret;

    if (kem == NULL || ss == NULL || ct == NULL || sk == NULL) {
        pqh_log_warn("kem", "decaps: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    /* No record for a decapsulation failure: it may reveal whether a ciphertext was rejected
     * (docs/DESIGN.md, section 13.1). Constructions log backend errors themselves. */
    if (kem->key_combiner == NULL) {
        ret = kem->decaps(ss, ct, sk);
    } else {
        uint8_t raw[PQH_KEM_MAX_LENGTH_SHARED_SECRET + 1];

        ret = kem->decaps(raw, ct, sk);
        if (ret == PQH_SUCCESS) {
            ret = pqh_key_combiner_derive(kem->key_combiner, ss, raw, ct);
        }
        PQH_MEM_cleanse(raw, sizeof(raw));
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, kem->length_shared_secret);
    }
    return ret;
}

size_t PQH_KEM_alg_count(void) {
    return pqh_kem_template_count;
}

const char *PQH_KEM_alg_identifier(size_t i) {
    if (i >= pqh_kem_template_count) {
        return NULL;
    }
    return pqh_kem_templates[i]->method_name;
}

int PQH_KEM_alg_is_enabled(const char *method_name) {
    if (method_name == NULL) {
        return 0;
    }
    for (size_t i = 0; i < pqh_kem_template_count; i++) {
        if (strcmp(pqh_kem_templates[i]->method_name, method_name) == 0) {
            return 1;
        }
    }
    return 0;
}
