/* SPDX-License-Identifier: Apache-2.0 */

/* Shared parts of the composite signature constructions; see sig_composite.h. */

#include <string.h>

#include "sig_composite.h"

#include "common/log.h"

/* Message representative (header). */
PQH_STATUS pqh_sig_composite_message(uint8_t *mp, size_t *mp_len, const uint8_t *prefix,
                                     const uint8_t *label, size_t label_len, PQH_HASH_ID prehash,
                                     const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                     size_t ctxlen) {
    size_t n = 0;

    if (label_len > PQH_SIG_COMPOSITE_LABEL_MAX || ctxlen > PQH_SIG_COMPOSITE_CTX_STR_MAX) {
        return PQH_ERROR;
    }
    memcpy(mp, prefix, PQH_SIG_COMPOSITE_PREFIX_LEN);
    n += PQH_SIG_COMPOSITE_PREFIX_LEN;
    memcpy(mp + n, label, label_len);
    n += label_len;
    mp[n++] = (uint8_t)ctxlen;
    if (ctxlen > 0) {
        memcpy(mp + n, ctx, ctxlen);
        n += ctxlen;
    }
    if (pqh_hash(prehash, mp + n, m, mlen) != PQH_SUCCESS) {
        return PQH_ERROR;
    }
    *mp_len = n + pqh_hash_len(prehash);
    return PQH_SUCCESS;
}

/* Length field (header). */
void pqh_sig_composite_put_len(uint8_t *out, size_t len) {
    out[0] = (uint8_t)(len >> 24);
    out[1] = (uint8_t)(len >> 16);
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)len;
}

/**
 * Reads a length field.
 *
 * @param in PQH_SIG_COMPOSITE_LEN_BYTES bytes, big-endian
 * @return The length.
 */
static size_t get_len(const uint8_t *in) {
    return ((size_t)in[0] << 24) | ((size_t)in[1] << 16) | ((size_t)in[2] << 8) | (size_t)in[3];
}

/* Checking (header). The signature is public: the checks may return early. */
PQH_STATUS pqh_sig_composite_check(const PQH_SIG_COMP_ID *comp, size_t n, const uint8_t *sig,
                                   size_t sig_len) {
    size_t at = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_SIG_COMP_META *meta = pqh_sig_comp_meta(comp[i]);
        size_t len;

        if (sig_len - at < PQH_SIG_COMPOSITE_LEN_BYTES) {
            pqh_log_debug("sig/composite", "signature %zu: no room for its length", i + 1);
            return PQH_ERR_VERIFY;
        }
        len = get_len(sig + at);
        at += PQH_SIG_COMPOSITE_LEN_BYTES;
        if (len < meta->sig_min_len || len > meta->sig_max_len || len > sig_len - at) {
            pqh_log_debug("sig/composite", "signature %zu: length %zu out of range", i + 1, len);
            return PQH_ERR_VERIFY;
        }
        at += len;
    }
    if (at != sig_len) {
        pqh_log_debug("sig/composite", "%zu bytes after the last signature", sig_len - at);
        return PQH_ERR_VERIFY;
    }
    return PQH_SUCCESS;
}

/* Next part (header). */
void pqh_sig_composite_next(const uint8_t *sig, size_t *at, const uint8_t **part,
                            size_t *part_len) {
    *part_len = get_len(sig + *at);
    *part = sig + *at + PQH_SIG_COMPOSITE_LEN_BYTES;
    *at += PQH_SIG_COMPOSITE_LEN_BYTES + *part_len;
}

/* Key generation (header). */
PQH_STATUS pqh_sig_composite_keypair(const PQH_SIG_COMP_ID *comp, size_t n, uint8_t *pk,
                                     uint8_t *sk) {
    size_t o_pk = 0, o_sk = 0, sk_len = 0;

    for (size_t i = 0; i < n; i++) {
        sk_len += pqh_sig_comp_meta(comp[i])->sk_len;
    }
    for (size_t i = 0; i < n; i++) {
        const PQH_SIG_COMP_META *meta = pqh_sig_comp_meta(comp[i]);

        if (pqh_comp_sig_keypair(comp[i], pk + o_pk, sk + o_sk) != PQH_SUCCESS) {
            PQH_MEM_cleanse(sk, sk_len);
            return PQH_ERROR;
        }
        o_pk += meta->pk_len;
        o_sk += meta->sk_len;
    }
    return PQH_SUCCESS;
}

/* Layout (header). */
void pqh_sig_composite_layout(const PQH_SIG_COMP_ID *comp, size_t n, PQH_SIG_VALUE value,
                              PQH_LAYOUT *out) {
    out->pqhybrid_defined = 1;
    for (size_t i = 0; i < n; i++) {
        const PQH_SIG_COMP_META *meta = pqh_sig_comp_meta(comp[i]);
        int ecdsa = meta->family == PQH_FAMILY_ECDSA, mldsa = meta->family == PQH_FAMILY_MLDSA;

        switch (value) {
        case PQH_SIG_VALUE_PK:
            pqh_sig_layout_add(out, comp[i], "pk", meta->pk_len, meta->pk_len);
            break;
        case PQH_SIG_VALUE_SK:
            pqh_sig_layout_add(out, comp[i], mldsa ? "sk (expanded)" : "sk", meta->sk_len,
                               meta->sk_len);
            break;
        default:
            pqh_sig_layout_add(out, comp[i], ecdsa ? "len || sig (DER)" : "len || sig",
                               PQH_SIG_COMPOSITE_LEN_BYTES + meta->sig_min_len,
                               PQH_SIG_COMPOSITE_LEN_BYTES + meta->sig_max_len);
            break;
        }
    }
}
