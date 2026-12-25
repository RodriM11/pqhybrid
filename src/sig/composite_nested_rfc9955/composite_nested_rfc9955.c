/* SPDX-License-Identifier: Apache-2.0 */

/* Composite signatures with strong nesting; see composite_nested_rfc9955.h. The code walks the
 * list of components in order and treats each the same way, whatever its kind.
 *
 * What component i signs is M' followed by the signature so far. Both operations keep one stack
 * buffer, buf = M' || signature: signing writes each component signature into buf right after
 * the previous ones, so component i signs the prefix of buf that ends where its own length field
 * starts, and the signature is then copied out; verification copies the signature in after M'
 * and verifies component i over the same prefix. */

#include <string.h>

#include "composite_nested_rfc9955.h"

#include "common/log.h"

/* Prefix of M' (docs/DESIGN.md, section 6.5): 32 ASCII bytes, distinct from RFC 10073's and
 * composite_parallel_rfc9955's. */
static const uint8_t prefix[PQH_SIG_COMPOSITE_PREFIX_LEN + 1] = "pqhybrid-composite-strong-nested";

/* Longest buf: M' and the build's longest signature. */
#define BUF_MAX (PQH_SIG_COMPOSITE_MP_MAX + PQH_SIG_MAX_LENGTH_SIGNATURE)

/* Key generation (header). */
PQH_STATUS pqh_composite_nested_rfc9955_keypair(const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p,
                                                uint8_t *pk, uint8_t *sk) {
    return pqh_sig_composite_keypair(p->components, p->n, pk, sk);
}

/* Signature generation (header). */
PQH_STATUS pqh_composite_nested_rfc9955_sign(const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p,
                                             uint8_t *sig, size_t *sig_len, const uint8_t *m,
                                             size_t mlen, const uint8_t *ctx, size_t ctxlen,
                                             const uint8_t *sk) {
    size_t mp_len = 0, at = 0, o_sk = 0, max = 0;
    uint8_t buf[BUF_MAX];
    PQH_STATUS ret;

    for (size_t i = 0; i < p->n; i++) {
        max += PQH_SIG_COMPOSITE_LEN_BYTES + pqh_sig_comp_meta(p->components[i])->sig_max_len;
    }
    ret = pqh_sig_composite_message(buf, &mp_len, prefix, p->label, p->label_len, p->prehash, m,
                                    mlen, ctx, ctxlen);
    /* component i signs buf[0 .. mp_len + at): M' and the signatures before it; the first failure
     * stops */
    for (size_t i = 0; i < p->n && ret == PQH_SUCCESS; i++) {
        PQH_SIG_COMP_ID id = p->components[i];
        uint8_t *field = buf + mp_len + at;
        size_t len = 0;
        /* the label is the context string of the components that accept one (ML-DSA) */
        int takes_ctx = (pqh_sig_comp_meta(id)->flags & PQH_COMP_F_CTX_STR) != 0;

        if (pqh_comp_sig_sign(id, field + PQH_SIG_COMPOSITE_LEN_BYTES, &len, buf, mp_len + at,
                              takes_ctx ? p->label : NULL, takes_ctx ? p->label_len : 0,
                              sk + o_sk) != PQH_SUCCESS) {
            pqh_log_debug("sig/composite_nested_rfc9955", "signature %zu: component failed", i + 1);
            ret = PQH_ERROR;
        }
        pqh_sig_composite_put_len(field, len);
        at += PQH_SIG_COMPOSITE_LEN_BYTES + len;
        o_sk += pqh_sig_comp_meta(id)->sk_len;
    }
    if (ret == PQH_SUCCESS) {
        memcpy(sig, buf + mp_len, at);
        *sig_len = at;
    } else {
        PQH_MEM_cleanse(sig, max);
        *sig_len = 0;
    }
    PQH_MEM_cleanse(buf, mp_len + at);
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/* Signature verification (header). */
PQH_STATUS pqh_composite_nested_rfc9955_verify(const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p,
                                               const uint8_t *m, size_t mlen, const uint8_t *sig,
                                               size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                                               const uint8_t *pk) {
    size_t mp_len = 0, o_pk = 0, at = 0;
    uint8_t buf[BUF_MAX];
    int failed = 0, error = 0;

    if (pqh_sig_composite_check(p->components, p->n, sig, sig_len) != PQH_SUCCESS) {
        return PQH_ERR_VERIFY;
    }
    if (pqh_sig_composite_message(buf, &mp_len, prefix, p->label, p->label_len, p->prehash, m, mlen,
                                  ctx, ctxlen) != PQH_SUCCESS) {
        return PQH_ERROR;
    }
    memcpy(buf + mp_len, sig, sig_len); /* sig_len is at most length_signature (PQH_SIG_verify) */
    /* every component is verified, whichever fails; component i over buf[0 .. mp_len + at) */
    for (size_t i = 0; i < p->n; i++) {
        PQH_SIG_COMP_ID id = p->components[i];
        size_t start = at, part_len;
        const uint8_t *part;
        /* the label is the context string of the components that accept one (ML-DSA) */
        int takes_ctx = (pqh_sig_comp_meta(id)->flags & PQH_COMP_F_CTX_STR) != 0;
        PQH_STATUS r;

        pqh_sig_composite_next(sig, &at, &part, &part_len);
        r = pqh_comp_sig_verify(id, buf, mp_len + start, part, part_len,
                                takes_ctx ? p->label : NULL, takes_ctx ? p->label_len : 0,
                                pk + o_pk);
        if (r == PQH_ERR_VERIFY) {
            failed = 1;
        } else if (r != PQH_SUCCESS) {
            error = 1;
        }
        o_pk += pqh_sig_comp_meta(id)->pk_len;
    }
    PQH_MEM_cleanse(buf, mp_len + sig_len);
    if (error) {
        return PQH_ERROR;
    }
    return failed ? PQH_ERR_VERIFY : PQH_SUCCESS;
}

/* Layout (header). */
void pqh_composite_nested_rfc9955_layout(const PQH_COMPOSITE_NESTED_RFC9955_PARAMS *p,
                                         PQH_SIG_VALUE value, PQH_LAYOUT *out) {
    pqh_sig_composite_layout(p->components, p->n, value, out);
}
