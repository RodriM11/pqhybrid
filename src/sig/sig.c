/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include "sig_internal.h"

PQH_SIG *pqh_sig_new_from_template(const PQH_SIG *tmpl) {
    PQH_SIG *sig;

    if (tmpl == NULL || !pqh_is_initialized()) {
        return NULL;
    }
    sig = malloc(sizeof(*sig));
    if (sig == NULL) {
        return NULL;
    }
    memcpy(sig, tmpl, sizeof(*sig));
    return sig;
}

PQH_SIG *PQH_SIG_new(const char *method_name) {
    if (method_name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pqh_sig_template_count; i++) {
        if (strcmp(pqh_sig_templates[i]->method_name, method_name) == 0) {
            return pqh_sig_new_from_template(pqh_sig_templates[i]);
        }
    }
    return NULL;
}

void PQH_SIG_free(PQH_SIG *sig) {
    free(sig);
}

PQH_STATUS PQH_SIG_keypair(const PQH_SIG *sig, uint8_t *pk, uint8_t *sk) {
    PQH_STATUS ret;

    if (sig == NULL || pk == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = sig->keypair(pk, sk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, sig->length_secret_key);
    }
    return ret;
}

/* Context-string rules (docs/DESIGN.md, section 5.3), checked before any cryptographic work. */
static PQH_STATUS check_ctx(const PQH_SIG *sig, const uint8_t *ctx, size_t ctx_len) {
    if (ctx_len == 0) {
        return PQH_SUCCESS;
    }
    if (sig->length_ctx_str_max == 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (ctx == NULL || ctx_len > sig->length_ctx_str_max) {
        return PQH_ERR_INVALID_ARG;
    }
    return PQH_SUCCESS;
}

PQH_STATUS PQH_SIG_sign(const PQH_SIG *sig, uint8_t *signature, size_t *signature_len,
                        const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                        const uint8_t *sk) {
    PQH_STATUS ret;

    if (sig == NULL || signature == NULL || signature_len == NULL || sk == NULL ||
        (msg == NULL && msg_len > 0)) {
        if (signature_len != NULL) {
            *signature_len = 0;
        }
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(sig, ctx, ctx_len);
    if (ret == PQH_SUCCESS) {
        *signature_len = sig->length_signature;
        ret = sig->sign(signature, signature_len, msg, msg_len, ctx_len > 0 ? ctx : NULL, ctx_len,
                        sk);
        if (ret == PQH_SUCCESS && *signature_len > sig->length_signature) {
            ret = PQH_ERROR;
        }
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(signature, sig->length_signature);
        *signature_len = 0;
    }
    return ret;
}

PQH_STATUS PQH_SIG_verify(const PQH_SIG *sig, const uint8_t *msg, size_t msg_len,
                          const uint8_t *signature, size_t signature_len, const uint8_t *ctx,
                          size_t ctx_len, const uint8_t *pk) {
    PQH_STATUS ret;

    if (sig == NULL || signature == NULL || pk == NULL || (msg == NULL && msg_len > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(sig, ctx, ctx_len);
    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (signature_len == 0 || signature_len > sig->length_signature) {
        return PQH_ERR_VERIFY;
    }
    return sig->verify(msg, msg_len, signature, signature_len, ctx_len > 0 ? ctx : NULL, ctx_len,
                       pk);
}

size_t PQH_SIG_alg_count(void) {
    return pqh_sig_template_count;
}

const char *PQH_SIG_alg_identifier(size_t i) {
    if (i >= pqh_sig_template_count) {
        return NULL;
    }
    return pqh_sig_templates[i]->method_name;
}

int PQH_SIG_alg_is_enabled(const char *method_name) {
    if (method_name == NULL) {
        return 0;
    }
    for (size_t i = 0; i < pqh_sig_template_count; i++) {
        if (strcmp(pqh_sig_templates[i]->method_name, method_name) == 0) {
            return 1;
        }
    }
    return 0;
}
