/* SPDX-License-Identifier: Apache-2.0 */

/* Composite signatures in parallel; see composite_parallel_rfc9955.h. The components work on their
 * slices of the keys and of the signature, so the only temporary is the message representative, on
 * the stack. */

#include <string.h>

#include "composite_parallel_rfc9955.h"

#include "common/log.h"

/* Prefix of M' (docs/DESIGN.md, section 6.5): 32 ASCII bytes, distinct from RFC 10073's and
 * composite_nested_rfc9955's. */
static const uint8_t prefix[PQH_SIG_COMPOSITE_PREFIX_LEN + 1] = "pqhybrid-composite-parallel-sigs";

/**
 * Lists the algorithm's components in order: the EC component and ML-DSA when present, then the
 * other PQ signature.
 *
 * @param p the algorithm's components
 * @param[out] comp the components, PQH_SIG_COMPOSITE_MAX entries
 * @return Their number, 2 or 3.
 */
static size_t components(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p, PQH_SIG_COMP_ID *comp) {
    size_t n = 0;

    if (p->has_classical) {
        comp[n++] = p->classical;
    }
    if (p->has_mldsa) {
        comp[n++] = p->mldsa;
    }
    comp[n++] = p->pq;
    return n;
}

/**
 * Length of the algorithm's private key.
 *
 * @param comp the components
 * @param n their number
 * @return The sum of their private-key lengths.
 */
static size_t sk_len(const PQH_SIG_COMP_ID *comp, size_t n) {
    size_t len = 0;

    for (size_t i = 0; i < n; i++) {
        len += pqh_sig_comp_meta(comp[i])->sk_len;
    }
    return len;
}

/**
 * The context a component signs with: Label for a component with CTX_STR, none otherwise.
 *
 * @param p the algorithm's parameters
 * @param id the component
 * @param[out] ctxlen the context's length
 * @return The context; NULL when *ctxlen is 0.
 */
static const uint8_t *component_ctx(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p,
                                    PQH_SIG_COMP_ID id, size_t *ctxlen) {
    if (pqh_sig_comp_meta(id)->flags & PQH_COMP_F_CTX_STR) {
        *ctxlen = p->label_len;
        return p->label;
    }
    *ctxlen = 0;
    return NULL;
}

/* Key generation (header). */
PQH_STATUS pqh_composite_parallel_rfc9955_keypair(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p,
                                                  uint8_t *pk, uint8_t *sk) {
    PQH_SIG_COMP_ID comp[PQH_SIG_COMPOSITE_MAX];
    size_t n = components(p, comp), o_pk = 0, o_sk = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_SIG_COMP_META *meta = pqh_sig_comp_meta(comp[i]);

        if (pqh_comp_sig_keypair(comp[i], pk + o_pk, sk + o_sk) != PQH_SUCCESS) {
            PQH_MEM_cleanse(sk, sk_len(comp, n));
            return PQH_ERROR;
        }
        o_pk += meta->pk_len;
        o_sk += meta->sk_len;
    }
    return PQH_SUCCESS;
}

/* Signature generation (header). */
PQH_STATUS pqh_composite_parallel_rfc9955_sign(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p,
                                               uint8_t *sig, size_t *sig_len, const uint8_t *m,
                                               size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                               const uint8_t *sk) {
    PQH_SIG_COMP_ID comp[PQH_SIG_COMPOSITE_MAX];
    size_t n = components(p, comp), mp_len = 0, at = 0, o_sk = 0, max = 0;
    uint8_t mp[PQH_SIG_COMPOSITE_MP_MAX];
    PQH_STATUS ret;

    for (size_t i = 0; i < n; i++) {
        max += PQH_SIG_COMPOSITE_LEN_BYTES + pqh_sig_comp_meta(comp[i])->sig_max_len;
    }
    ret = pqh_sig_composite_message(mp, &mp_len, prefix, p->label, p->label_len, p->prehash, m,
                                    mlen, ctx, ctxlen);
    /* the components sign in order; the first failure stops */
    for (size_t i = 0; i < n && ret == PQH_SUCCESS; i++) {
        const PQH_SIG_COMP_META *meta = pqh_sig_comp_meta(comp[i]);
        size_t len = 0, clen;
        const uint8_t *c = component_ctx(p, comp[i], &clen);

        if (pqh_comp_sig_sign(comp[i], sig + at + PQH_SIG_COMPOSITE_LEN_BYTES, &len, mp, mp_len, c,
                              clen, sk + o_sk) != PQH_SUCCESS) {
            pqh_log_debug("sig/composite_parallel_rfc9955", "signature %zu: component failed",
                          i + 1);
            ret = PQH_ERROR;
        }
        pqh_sig_composite_put_len(sig + at, len);
        at += PQH_SIG_COMPOSITE_LEN_BYTES + len;
        o_sk += meta->sk_len;
    }
    PQH_MEM_cleanse(mp, sizeof(mp));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sig, max);
        *sig_len = 0;
        return PQH_ERROR;
    }
    *sig_len = at;
    return PQH_SUCCESS;
}

/* Signature verification (header). */
PQH_STATUS pqh_composite_parallel_rfc9955_verify(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p,
                                                 const uint8_t *m, size_t mlen, const uint8_t *sig,
                                                 size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                                                 const uint8_t *pk) {
    PQH_SIG_COMP_ID comp[PQH_SIG_COMPOSITE_MAX];
    const uint8_t *part[PQH_SIG_COMPOSITE_MAX];
    size_t n = components(p, comp), part_len[PQH_SIG_COMPOSITE_MAX], mp_len = 0, o_pk = 0;
    uint8_t mp[PQH_SIG_COMPOSITE_MP_MAX];
    int failed = 0, error = 0;

    if (pqh_sig_composite_split(comp, n, sig, sig_len, part, part_len) != PQH_SUCCESS) {
        return PQH_ERR_VERIFY;
    }
    if (pqh_sig_composite_message(mp, &mp_len, prefix, p->label, p->label_len, p->prehash, m, mlen,
                                  ctx, ctxlen) != PQH_SUCCESS) {
        return PQH_ERROR;
    }
    /* every component is verified, whichever fails */
    for (size_t i = 0; i < n; i++) {
        size_t clen;
        const uint8_t *c = component_ctx(p, comp[i], &clen);
        PQH_STATUS r =
            pqh_comp_sig_verify(comp[i], mp, mp_len, part[i], part_len[i], c, clen, pk + o_pk);

        if (r == PQH_ERR_VERIFY) {
            failed = 1;
        } else if (r != PQH_SUCCESS) {
            error = 1;
        }
        o_pk += pqh_sig_comp_meta(comp[i])->pk_len;
    }
    if (error) {
        return PQH_ERROR;
    }
    return failed ? PQH_ERR_VERIFY : PQH_SUCCESS;
}

/* Layout (header). */
void pqh_composite_parallel_rfc9955_layout(const PQH_COMPOSITE_PARALLEL_RFC9955_PARAMS *p,
                                           PQH_SIG_VALUE value, PQH_LAYOUT *out) {
    PQH_SIG_COMP_ID comp[PQH_SIG_COMPOSITE_MAX];
    size_t n = components(p, comp);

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
