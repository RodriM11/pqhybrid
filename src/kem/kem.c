/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include "kem_internal.h"

PQH_KEM *pqh_kem_new_from_template(const PQH_KEM *tmpl) {
    PQH_KEM *kem;

    if (tmpl == NULL || !pqh_is_initialized()) {
        return NULL;
    }
    kem = malloc(sizeof(*kem));
    if (kem == NULL) {
        return NULL;
    }
    memcpy(kem, tmpl, sizeof(*kem));
    return kem;
}

PQH_KEM *PQH_KEM_new(const char *method_name) {
    if (method_name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pqh_kem_template_count; i++) {
        if (strcmp(pqh_kem_templates[i]->method_name, method_name) == 0) {
            return pqh_kem_new_from_template(pqh_kem_templates[i]);
        }
    }
    return NULL;
}

void PQH_KEM_free(PQH_KEM *kem) {
    free(kem);
}

PQH_STATUS PQH_KEM_keypair(const PQH_KEM *kem, uint8_t *pk, uint8_t *sk) {
    PQH_STATUS ret;

    if (kem == NULL || pk == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = kem->keypair(pk, sk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, kem->length_secret_key);
    }
    return ret;
}

PQH_STATUS PQH_KEM_encaps(const PQH_KEM *kem, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    PQH_STATUS ret;

    if (kem == NULL || ct == NULL || ss == NULL || pk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = kem->encaps(ct, ss, pk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, kem->length_shared_secret);
    }
    return ret;
}

PQH_STATUS PQH_KEM_decaps(const PQH_KEM *kem, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    PQH_STATUS ret;

    if (kem == NULL || ss == NULL || ct == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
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
