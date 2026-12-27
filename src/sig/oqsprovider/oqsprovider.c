/* SPDX-License-Identifier: Apache-2.0 */

/* The hybrid signatures of oqs-provider; see oqsprovider.h. Every value is written and read in
 * place; the only temporaries are the ECDSA scalar and public keys, cleansed after use. */

#include <string.h>

#include "oqsprovider.h"

#include "common/log.h"

/* Longest ECDSA public key and scalar this construction handles (P-384). */
#define TRAD_PK_MAX 97
#define TRAD_SK_MAX 48

/**
 * The curve of an ECDSA component.
 *
 * @param id the classical component, ECDSA P-256 or P-384 (PQH_OQSPROVIDER_SIG_CHECK)
 * @return Its curve.
 */
static PQH_EC_CURVE ec_curve(PQH_SIG_COMP_ID id) {
    return id == PQH_COMP_ECDSA_P384_SHA384 ? PQH_EC_P384 : PQH_EC_P256;
}

/**
 * Writes a length field.
 *
 * @param[out] out 4 bytes
 * @param len the length
 */
static void put_len(uint8_t *out, size_t len) {
    out[0] = (uint8_t)(len >> 24);
    out[1] = (uint8_t)(len >> 16);
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)len;
}

/**
 * Reads a length field.
 *
 * @param in 4 bytes
 * @return The length.
 */
static size_t get_len(const uint8_t *in) {
    return (size_t)in[0] << 24 | (size_t)in[1] << 16 | (size_t)in[2] << 8 | (size_t)in[3];
}

/* Key generation (header). */
PQH_STATUS pqh_oqsprovider_sig_keypair(const PQH_OQSPROVIDER_SIG_PARAMS *p, uint8_t *pk,
                                       uint8_t *sk) {
    const PQH_SIG_COMP_META *t = pqh_sig_comp_meta(p->classical), *q = pqh_sig_comp_meta(p->pq);
    const PQH_EC_CURVE curve = ec_curve(p->classical);
    const size_t lt = pqh_ec_private_key_with_pk_len(curve);
    uint8_t *pk_t = pk + PQH_OQSPROVIDER_SIG_LEN_FIELD, *sk_t = sk + PQH_OQSPROVIDER_SIG_LEN_FIELD;
    uint8_t d[TRAD_SK_MAX];
    PQH_STATUS ret = pqh_comp_sig_keypair(p->classical, pk_t, d);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_sig_keypair(p->pq, pk_t + t->pk_len, sk_t + lt);
    }
    if (ret == PQH_SUCCESS) {
        put_len(pk, t->pk_len);
        put_len(sk, lt);
        pqh_ec_private_key_with_pk_encode(curve, sk_t, d, pk_t);
    }
    PQH_MEM_cleanse(d, sizeof(d));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_OQSPROVIDER_SIG_LEN_FIELD + lt + q->sk_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/**
 * Reads the ECDSA scalar from the secret key: checks the length field and the exact ECPrivateKey
 * framing, and that the embedded public key is the scalar's.
 *
 * @param p the algorithm's components
 * @param[out] d the scalar
 * @param sk the secret key
 * @return PQH_SUCCESS, or PQH_ERROR for another length or framing, a public key that is not the
 *         scalar's, or a component failure.
 */
static PQH_STATUS trad_sk_decode(const PQH_OQSPROVIDER_SIG_PARAMS *p, uint8_t *d,
                                 const uint8_t *sk) {
    const PQH_EC_CURVE curve = ec_curve(p->classical);
    uint8_t point[TRAD_PK_MAX], computed[TRAD_PK_MAX];
    PQH_STATUS ret;

    if (get_len(sk) != pqh_ec_private_key_with_pk_len(curve)) {
        pqh_log_debug("sig/oqsprovider", "secret key: length field is not the classical secret "
                                         "key's length");
        return PQH_ERROR;
    }
    ret = pqh_ec_private_key_with_pk_decode(curve, d, point, sk + PQH_OQSPROVIDER_SIG_LEN_FIELD);
    if (ret != PQH_SUCCESS) {
        pqh_log_debug("sig/oqsprovider", "secret key: unexpected ECPrivateKey encoding");
        return ret;
    }
    ret = pqh_comp_sig_pk_from_sk(p->classical, computed, d);
    if (ret == PQH_SUCCESS &&
        memcmp(point, computed, pqh_sig_comp_meta(p->classical)->pk_len) != 0) {
        pqh_log_debug("sig/oqsprovider", "secret key: the ECPrivateKey's public key is not the "
                                         "scalar's");
        ret = PQH_ERROR;
    }
    return ret;
}

/* Signature generation (header). */
PQH_STATUS pqh_oqsprovider_sig_sign(const PQH_OQSPROVIDER_SIG_PARAMS *p, uint8_t *sig,
                                    size_t *sig_len, const uint8_t *m, size_t mlen,
                                    const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const size_t lt = pqh_ec_private_key_with_pk_len(ec_curve(p->classical));
    const PQH_SIG_COMP_META *q = pqh_sig_comp_meta(p->pq);
    uint8_t d[TRAD_SK_MAX];
    size_t len_t = 0, len_q = 0;
    PQH_STATUS ret = trad_sk_decode(p, d, sk);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_sig_sign(p->classical, sig + PQH_OQSPROVIDER_SIG_LEN_FIELD, &len_t, m, mlen,
                                NULL, 0, d);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_sig_sign(p->pq, sig + PQH_OQSPROVIDER_SIG_LEN_FIELD + len_t, &len_q, m, mlen,
                                ctx, ctxlen, sk + PQH_OQSPROVIDER_SIG_LEN_FIELD + lt);
    }
    PQH_MEM_cleanse(d, sizeof(d));
    if (ret != PQH_SUCCESS || len_q < q->sig_min_len || len_q > q->sig_max_len) {
        *sig_len = 0;
        return PQH_ERROR;
    }
    put_len(sig, len_t);
    *sig_len = PQH_OQSPROVIDER_SIG_LEN_FIELD + len_t + len_q;
    return PQH_SUCCESS;
}

/* Signature verification (header). */
PQH_STATUS pqh_oqsprovider_sig_verify(const PQH_OQSPROVIDER_SIG_PARAMS *p, const uint8_t *m,
                                      size_t mlen, const uint8_t *sig, size_t sig_len,
                                      const uint8_t *ctx, size_t ctxlen, const uint8_t *pk) {
    const PQH_SIG_COMP_META *t = pqh_sig_comp_meta(p->classical), *q = pqh_sig_comp_meta(p->pq);
    size_t len_t, len_q;
    PQH_STATUS ret_t, ret_q;

    if (sig_len < PQH_OQSPROVIDER_SIG_LEN_FIELD || get_len(pk) != t->pk_len) {
        pqh_log_debug("sig/oqsprovider", "signature or public key: missing or wrong length field");
        return PQH_ERR_VERIFY;
    }
    len_t = get_len(sig);
    if (len_t < t->sig_min_len || len_t > t->sig_max_len ||
        sig_len - PQH_OQSPROVIDER_SIG_LEN_FIELD < len_t) {
        pqh_log_debug("sig/oqsprovider", "signature: classical length %zu out of range", len_t);
        return PQH_ERR_VERIFY;
    }
    len_q = sig_len - PQH_OQSPROVIDER_SIG_LEN_FIELD - len_t;
    if (len_q < q->sig_min_len || len_q > q->sig_max_len) {
        pqh_log_debug("sig/oqsprovider", "signature: PQ length %zu out of range", len_q);
        return PQH_ERR_VERIFY;
    }
    pk += PQH_OQSPROVIDER_SIG_LEN_FIELD;
    sig += PQH_OQSPROVIDER_SIG_LEN_FIELD;
    /* both components are verified, whichever fails */
    ret_t = pqh_comp_sig_verify(p->classical, m, mlen, sig, len_t, NULL, 0, pk);
    ret_q = pqh_comp_sig_verify(p->pq, m, mlen, sig + len_t, len_q, ctx, ctxlen, pk + t->pk_len);
    if (ret_t == PQH_SUCCESS && ret_q == PQH_SUCCESS) {
        return PQH_SUCCESS;
    }
    if ((ret_t != PQH_SUCCESS && ret_t != PQH_ERR_VERIFY) ||
        (ret_q != PQH_SUCCESS && ret_q != PQH_ERR_VERIFY)) {
        return PQH_ERROR;
    }
    return PQH_ERR_VERIFY;
}

/* Layout (header). */
void pqh_oqsprovider_sig_layout(const PQH_OQSPROVIDER_SIG_PARAMS *p, PQH_SIG_VALUE value,
                                PQH_LAYOUT *out) {
    const PQH_SIG_COMP_META *t = pqh_sig_comp_meta(p->classical), *q = pqh_sig_comp_meta(p->pq);
    const size_t lt = pqh_ec_private_key_with_pk_len(ec_curve(p->classical));
    const size_t lf = PQH_OQSPROVIDER_SIG_LEN_FIELD;

    switch (value) {
    case PQH_SIG_VALUE_PK:
        pqh_sig_layout_add(out, PQH_SIG_LAYOUT_WHOLE, "length of classical pk", lf, lf);
        pqh_sig_layout_add(out, p->classical, "classical pk", t->pk_len, t->pk_len);
        pqh_sig_layout_add(out, p->pq, "PQ pk", q->pk_len, q->pk_len);
        break;
    case PQH_SIG_VALUE_SK:
        pqh_sig_layout_add(out, PQH_SIG_LAYOUT_WHOLE, "length of classical sk", lf, lf);
        pqh_sig_layout_add(out, p->classical, "classical sk (ECPrivateKey with public key)", lt,
                           lt);
        pqh_sig_layout_add(out, p->pq, "PQ sk", q->sk_len, q->sk_len);
        break;
    default:
        pqh_sig_layout_add(out, PQH_SIG_LAYOUT_WHOLE, "length of classical sig", lf, lf);
        pqh_sig_layout_add(out, p->classical, "classical sig (DER)", t->sig_min_len,
                           t->sig_max_len);
        pqh_sig_layout_add(out, p->pq, "PQ sig", q->sig_min_len, q->sig_max_len);
        break;
    }
}
