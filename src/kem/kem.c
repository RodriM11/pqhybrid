/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include "kem_internal.h"

#include "common/log.h"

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

void PQH_KEM_free(PQH_KEM *kem) {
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
    ret = kem->encaps(ct, ss, pk);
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
    ret = kem->decaps(ss, ct, sk);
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
