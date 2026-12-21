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
    const PQH_KEY_COMBINER *c = pqh_key_combiner_find(combiner_name);
    const PQH_KEM *tmpl;
    PQH_KEM *kem;
    size_t len;

    if (method_name == NULL || c == NULL) {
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
    len = domain_sep != NULL
              ? domain_sep_len
              : strlen("pqhybrid:") + strlen(tmpl->method_name) + 1 + strlen(c->name);
    if (len > c->max_domain_sep_len) {
        pqh_log_warn("kem", "%s: domain separator longer than %zu bytes", c->name,
                     c->max_domain_sep_len);
        return NULL;
    }
    kem = pqh_kem_new_from_template(tmpl);
    if (kem == NULL) {
        return NULL;
    }
    kem->domain_sep = malloc(len > 0 ? len : 1);
    if (kem->domain_sep == NULL) {
        pqh_log_error("kem", "%s: out of memory", tmpl->method_name);
        free(kem);
        return NULL;
    }
    if (domain_sep != NULL) {
        if (len > 0) {
            memcpy(kem->domain_sep, domain_sep, len);
        }
    } else {
        size_t o = 0;
        memcpy(kem->domain_sep, "pqhybrid:", 9);
        o += 9;
        memcpy(kem->domain_sep + o, tmpl->method_name, strlen(tmpl->method_name));
        o += strlen(tmpl->method_name);
        kem->domain_sep[o++] = ':';
        memcpy(kem->domain_sep + o, c->name, strlen(c->name));
    }
    kem->domain_sep_len = len;
    kem->key_combiner = c;
    kem->combiner = c->name;
    kem->length_raw_shared_secret = tmpl->length_shared_secret;
    kem->length_shared_secret = c->out_len;
    kem->raw_shared_secret = 0;
    kem->standard = 0;
    return kem;
}

size_t PQH_KEM_combiner_count(void) {
    return pqh_key_combiner_count;
}

const char *PQH_KEM_combiner_identifier(size_t i) {
    return i < pqh_key_combiner_count ? pqh_key_combiners[i]->name : NULL;
}

void PQH_KEM_free(PQH_KEM *kem) {
    if (kem == NULL) {
        return;
    }
    if (kem->domain_sep != NULL) {
        PQH_MEM_cleanse(kem->domain_sep, kem->domain_sep_len);
        free(kem->domain_sep);
    }
    free(kem);
}

/**
 * Applies the object's key combiner, if any, to the raw secret produced by the algorithm.
 *
 * @param kem the object
 * @param[out] ss output shared secret, kem->length_shared_secret bytes
 * @param raw raw secret, kem->length_raw_shared_secret bytes (cleansed by the caller)
 * @param ct ciphertext, kem->length_ciphertext bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the derivation fails.
 */
static PQH_STATUS combine(const PQH_KEM *kem, uint8_t *ss, const uint8_t *raw, const uint8_t *ct) {
    return kem->key_combiner->derive(ss, raw, kem->length_raw_shared_secret, ct,
                                     kem->length_ciphertext, kem->domain_sep, kem->domain_sep_len);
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
            ret = combine(kem, ss, raw, ct);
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
            ret = combine(kem, ss, raw, ct);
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
