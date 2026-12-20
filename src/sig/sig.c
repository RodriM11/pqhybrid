/* SPDX-License-Identifier: Apache-2.0 */

#include <stdlib.h>
#include <string.h>

#include "sig_internal.h"

#include "common/log.h"

PQH_SIG *pqh_sig_new_from_template(const PQH_SIG *tmpl) {
    PQH_SIG *sig;

    if (tmpl == NULL) {
        return NULL;
    }
    if (!pqh_is_initialized()) {
        pqh_log_warn("sig", "%s: PQH_init() has not been called", tmpl->method_name);
        return NULL;
    }
    sig = malloc(sizeof(*sig));
    if (sig == NULL) {
        pqh_log_error("sig", "%s: out of memory", tmpl->method_name);
        return NULL;
    }
    memcpy(sig, tmpl, sizeof(*sig));
    return sig;
}

PQH_SIG *PQH_SIG_new(const char *method_name) {
    if (method_name == NULL) {
        pqh_log_warn("sig", "NULL algorithm name");
        return NULL;
    }
    for (size_t i = 0; i < pqh_sig_template_count; i++) {
        if (strcmp(pqh_sig_templates[i]->method_name, method_name) == 0) {
            return pqh_sig_new_from_template(pqh_sig_templates[i]);
        }
    }
    /* The name comes from the caller and is not secret, but it is not printed: it may be
     * arbitrary text. */
    pqh_log_warn("sig", "algorithm not found or not enabled in this build");
    return NULL;
}

void PQH_SIG_free(PQH_SIG *sig) {
    free(sig);
}

PQH_STATUS PQH_SIG_keypair(const PQH_SIG *sig, uint8_t *pk, uint8_t *sk) {
    PQH_STATUS ret;

    if (sig == NULL || pk == NULL || sk == NULL) {
        pqh_log_warn("sig", "keypair: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    ret = sig->keypair(pk, sk);
    if (ret != PQH_SUCCESS) {
        pqh_log_error("sig", "%s: keypair failed (status %d)", sig->method_name, (int)ret);
        PQH_MEM_cleanse(sk, sig->length_secret_key);
    }
    return ret;
}

/**
 * Context-string rules (docs/DESIGN.md, section 5.3), checked before any cryptographic work.
 *
 * @param sig algorithm
 * @param ctx context string; may be NULL if ctx_len is 0
 * @param ctx_len context length; 0 means no context
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a non-empty context on an algorithm without
 *         context support; PQH_ERR_INVALID_ARG for a NULL or too long context.
 */
static PQH_STATUS check_ctx(const PQH_SIG *sig, const uint8_t *ctx, size_t ctx_len) {
    if (ctx_len == 0) {
        return PQH_SUCCESS;
    }
    if (sig->length_ctx_str_max == 0) {
        pqh_log_warn("sig", "%s: context strings are not supported", sig->method_name);
        return PQH_ERR_UNSUPPORTED;
    }
    if (ctx == NULL) {
        pqh_log_warn("sig", "%s: NULL context with non-zero length", sig->method_name);
        return PQH_ERR_INVALID_ARG;
    }
    if (ctx_len > sig->length_ctx_str_max) {
        pqh_log_warn("sig", "%s: context length %zu exceeds the maximum %zu", sig->method_name,
                     ctx_len, sig->length_ctx_str_max);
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
        pqh_log_warn("sig", "sign: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(sig, ctx, ctx_len);
    if (ret == PQH_SUCCESS) {
        *signature_len = sig->length_signature;
        ret = sig->sign(signature, signature_len, msg, msg_len, ctx_len > 0 ? ctx : NULL, ctx_len,
                        sk);
        if (ret == PQH_SUCCESS && *signature_len > sig->length_signature) {
            pqh_log_error("sig", "%s: signature longer than the maximum %zu", sig->method_name,
                          sig->length_signature);
            ret = PQH_ERROR;
        } else if (ret != PQH_SUCCESS) {
            pqh_log_error("sig", "%s: sign failed (status %d)", sig->method_name, (int)ret);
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
        pqh_log_warn("sig", "verify: NULL argument");
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(sig, ctx, ctx_len);
    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (signature_len == 0 || signature_len > sig->length_signature) {
        pqh_log_debug("sig", "%s: signature length %zu out of range", sig->method_name,
                      signature_len);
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
