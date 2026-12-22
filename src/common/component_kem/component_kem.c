/* SPDX-License-Identifier: Apache-2.0 */

#include "component_kem.h"

/**
 * Table entry of a component.
 *
 * @param id component identifier
 * @return The entry, or NULL if id is out of range or the component is not in this build.
 */
static const PQH_COMP_KEM_IMPL *impl_of(PQH_KEM_COMP_ID id) {
    return (size_t)id < (size_t)PQH_KEM_COMP__COUNT ? pqh_comp_kem_table[id] : NULL;
}

int pqh_comp_kem_available(PQH_KEM_COMP_ID id) {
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
static PQH_STATUS prepare(PQH_KEM_COMP_ID id, const PQH_COMP_KEM_IMPL **impl,
                          const PQH_KEM_COMP_META **meta) {
    *impl = impl_of(id);
    if (*impl == NULL) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (!pqh_is_initialized()) {
        return PQH_ERR_NOT_INIT;
    }
    *meta = pqh_kem_comp_meta(id);
    return PQH_SUCCESS;
}

PQH_STATUS pqh_comp_kem_keypair(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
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

PQH_STATUS pqh_comp_kem_keypair_from_seed(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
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

PQH_STATUS pqh_comp_kem_pk_from_sk(PQH_KEM_COMP_ID id, uint8_t *pk, const uint8_t *sk) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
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

PQH_STATUS pqh_comp_kem_encaps(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (ct == NULL || ss == NULL || pk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = impl->encaps(impl->h, ct, ss, pk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, meta->ss_len);
    }
    return ret;
}

PQH_STATUS pqh_comp_kem_encaps_derand(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk, const uint8_t *coins) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (impl->encaps_derand == NULL) {
        return PQH_ERR_UNSUPPORTED;
    }
    if (ct == NULL || ss == NULL || pk == NULL || coins == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = impl->encaps_derand(impl->h, ct, ss, pk, coins);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, meta->ss_len);
    }
    return ret;
}

PQH_STATUS pqh_comp_kem_decaps(PQH_KEM_COMP_ID id, uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk) {
    const PQH_COMP_KEM_IMPL *impl;
    const PQH_KEM_COMP_META *meta;
    PQH_STATUS ret = prepare(id, &impl, &meta);

    if (ret != PQH_SUCCESS) {
        return ret;
    }
    if (ss == NULL || ct == NULL || sk == NULL) {
        return PQH_ERR_INVALID_ARG;
    }
    ret = impl->decaps(impl->h, ss, ct, sk);
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, meta->ss_len);
    }
    return ret;
}
