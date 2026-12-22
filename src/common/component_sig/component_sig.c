/* SPDX-License-Identifier: Apache-2.0 */

#include "component_sig.h"

/**
 * Table entry of a component.
 *
 * @param id component identifier
 * @return The entry, or NULL if id is out of range or the component is not in this build.
 */
static const PQH_COMP_SIG_IMPL *impl_of(PQH_SIG_COMP_ID id) {
    return (size_t)id < (size_t)PQH_SIG_COMP__COUNT ? pqh_comp_sig_table[id] : NULL;
}

/* 1 if the component is in this build. */
int pqh_comp_sig_available(PQH_SIG_COMP_ID id) {
    return impl_of(id) != NULL;
}

/**
 * Checks common to every operation: the component is in the build and the library is initialised.
 *
 * @param id component identifier
 * @param[out] impl the component's table entry, set on success
 * @param[out] meta the component's metadata, set on success
 * @return PQH_SUCCESS, PQH_ERR_UNSUPPORTED or PQH_ERR_NOT_INIT.
 */
static PQH_STATUS prepare(PQH_SIG_COMP_ID id, const PQH_COMP_SIG_IMPL **impl,
                          const PQH_SIG_COMP_META **meta) {
    *impl = impl_of(id);
    if (*impl == NULL) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    *meta = pqh_sig_comp_meta(id);
    return PQH_SUCCESS;
}

/**
 * Context-string rules (section 7.3): an empty context is no context; a non-empty one needs
 * CTX_STR and is never ignored.
 *
 * @param meta the component's metadata
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for a non-empty context without CTX_STR;
 *         PQH_ERR_INVALID_ARG for a NULL non-empty context.
 */
static PQH_STATUS check_ctx(const PQH_SIG_COMP_META *meta, const uint8_t *ctx, size_t ctxlen) {
    if (ctxlen == 0) {
        return PQH_SUCCESS;
    }
    if ((meta->flags & PQH_COMP_F_CTX_STR) == 0) {
        return PQH_ERR_UNSUPPORTED;
    }
    return ctx == NULL ? PQH_ERR_INVALID_ARG : PQH_SUCCESS;
}

PQH_STATUS pqh_comp_sig_keypair(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk) {
    const PQH_COMP_SIG_IMPL *impl;
    const PQH_SIG_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (pk == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = impl->keypair(impl->h, pk, sk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, meta->sk_len);
    }
    return ret;
}

PQH_STATUS pqh_comp_sig_keypair_from_seed(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed) {
    const PQH_COMP_SIG_IMPL *impl;
    const PQH_SIG_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (impl->keypair_from_seed == NULL) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (pk == NULL || sk == NULL || seed == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = impl->keypair_from_seed(impl->h, pk, sk, seed);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, meta->sk_len);
    }
    return ret;
}

PQH_STATUS pqh_comp_sig_pk_from_sk(PQH_SIG_COMP_ID id, uint8_t *pk, const uint8_t *sk) {
    const PQH_COMP_SIG_IMPL *impl;
    const PQH_SIG_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (impl->pk_from_sk == NULL) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (pk == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    return impl->pk_from_sk(impl->h, pk, sk);
}

PQH_STATUS pqh_comp_sig_sign(PQH_SIG_COMP_ID id, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                             size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const PQH_COMP_SIG_IMPL *impl;
    const PQH_SIG_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (sig_len != NULL) {
        *sig_len = 0;
    }
    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (sig == NULL || sig_len == NULL || sk == NULL || (m == NULL && mlen > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(meta, ctx, ctxlen);
    if (ret == PQH_SUCCESS) {
        *sig_len = meta->sig_max_len;
        ret = impl->sign(impl->h, sig, sig_len, m, mlen, ctx, ctxlen, sk);
        if (ret == PQH_SUCCESS && (*sig_len < meta->sig_min_len || *sig_len > meta->sig_max_len)) {
            ret = PQH_ERROR;
        }
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sig, meta->sig_max_len);
        *sig_len = 0;
    }
    return ret;
}

PQH_STATUS pqh_comp_sig_verify(PQH_SIG_COMP_ID id, const uint8_t *m, size_t mlen,
                               const uint8_t *sig, size_t sig_len, const uint8_t *ctx,
                               size_t ctxlen, const uint8_t *pk) {
    const PQH_COMP_SIG_IMPL *impl;
    const PQH_SIG_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (sig == NULL || pk == NULL || (m == NULL && mlen > 0)) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = check_ctx(meta, ctx, ctxlen);
    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (sig_len < meta->sig_min_len || sig_len > meta->sig_max_len) {
        return PQH_ERR_VERIFY;
    }
    return impl->verify(impl->h, m, mlen, sig, sig_len, ctx, ctxlen, pk);
}
