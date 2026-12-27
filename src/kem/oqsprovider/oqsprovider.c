/* SPDX-License-Identifier: Apache-2.0 */

/* The hybrid KEMs of oqs-provider; see oqsprovider.h. Every value is written and read in place;
 * the only temporaries are the classical component's raw key and public key, cleansed after use. */

#include <string.h>

#include "oqsprovider.h"

#include "common/log.h"

/* Longest classical public key and private key this construction handles (P-384, X448). */
#define TRAD_PK_MAX 97
#define TRAD_SK_MAX 56

/**
 * The curve whose ECPrivateKey frames the classical secret key.
 *
 * @param id the classical component
 * @param[out] curve the curve, for ECDH P-256/P-384
 * @return 1 for ECDH, 0 for a component whose secret key is used raw (X25519, X448).
 */
static int ec_curve(PQH_KEM_COMP_ID id, PQH_EC_CURVE *curve) {
    switch (id) {
    case PQH_COMP_ECDH_P256:
        *curve = PQH_EC_P256;
        return 1;
    case PQH_COMP_ECDH_P384:
        *curve = PQH_EC_P384;
        return 1;
    default:
        return 0;
    }
}

/**
 * Length of the classical secret key in the hybrid secret key.
 *
 * @param id the classical component
 * @return Its ECPrivateKey's length for ECDH, its raw length otherwise.
 */
static size_t trad_sk_len(PQH_KEM_COMP_ID id) {
    PQH_EC_CURVE curve;

    return ec_curve(id, &curve) ? pqh_ec_private_key_with_pk_len(curve)
                                : pqh_kem_comp_meta(id)->sk_len;
}

/**
 * The components in the algorithm's order.
 *
 * @param p the algorithm's parameters
 * @param[out] ids the first and the second component
 */
static void wire_order(const PQH_OQSPROVIDER_KEM_PARAMS *p, PQH_KEM_COMP_ID ids[2]) {
    ids[0] = p->order == PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST ? p->pq : p->classical;
    ids[1] = p->order == PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST ? p->classical : p->pq;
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
 * Whether a length field holds a given length.
 *
 * @param in 4 bytes
 * @param len the length expected
 * @return 1 if equal, 0 otherwise.
 */
static int len_is(const uint8_t *in, size_t len) {
    return ((size_t)in[0] << 24 | (size_t)in[1] << 16 | (size_t)in[2] << 8 | (size_t)in[3]) == len;
}

/**
 * Reads the classical component's raw secret key from the hybrid secret key: for ECDH, checks the
 * exact ECPrivateKey framing, extracts the scalar, and checks that the embedded public key is the
 * scalar's.
 *
 * @param id the classical component
 * @param[out] raw its raw secret key
 * @param in the classical secret key, trad_sk_len(id) bytes
 * @return PQH_SUCCESS, or PQH_ERROR for another framing, a public key that is not the scalar's,
 *         or a component failure.
 */
static PQH_STATUS trad_sk_decode(PQH_KEM_COMP_ID id, uint8_t *raw, const uint8_t *in) {
    uint8_t point[TRAD_PK_MAX], computed[TRAD_PK_MAX];
    PQH_EC_CURVE curve;
    PQH_STATUS ret;

    if (!ec_curve(id, &curve)) {
        memcpy(raw, in, pqh_kem_comp_meta(id)->sk_len);
        return PQH_SUCCESS;
    }
    ret = pqh_ec_private_key_with_pk_decode(curve, raw, point, in);
    if (ret != PQH_SUCCESS) {
        pqh_log_debug("kem/oqsprovider", "secret key: unexpected ECPrivateKey encoding");
        return ret;
    }
    ret = pqh_comp_kem_pk_from_sk(id, computed, raw);
    if (ret == PQH_SUCCESS && memcmp(point, computed, pqh_kem_comp_meta(id)->pk_len) != 0) {
        pqh_log_debug("kem/oqsprovider", "secret key: the ECPrivateKey's public key is not the "
                                         "scalar's");
        ret = PQH_ERROR;
    }
    return ret;
}

/* Key generation (header). */
PQH_STATUS pqh_oqsprovider_kem_keypair(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *pk,
                                       uint8_t *sk) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical), *q = pqh_kem_comp_meta(p->pq);
    const size_t lt = trad_sk_len(p->classical);
    const int pq_first = p->order == PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST;
    uint8_t *pk_t = pk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? q->pk_len : 0);
    uint8_t *pk_q = pk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? 0 : t->pk_len);
    uint8_t *sk_t = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? q->sk_len : 0);
    uint8_t *sk_q = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? 0 : lt);
    uint8_t raw[TRAD_SK_MAX];
    PQH_EC_CURVE curve;
    PQH_STATUS ret = pqh_comp_kem_keypair(p->classical, pk_t, raw);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair(p->pq, pk_q, sk_q);
    }
    if (ret == PQH_SUCCESS) {
        put_len(pk, t->pk_len);
        put_len(sk, lt);
        if (ec_curve(p->classical, &curve)) {
            pqh_ec_private_key_with_pk_encode(curve, sk_t, raw, pk_t);
        } else {
            memcpy(sk_t, raw, t->sk_len);
        }
    }
    PQH_MEM_cleanse(raw, sizeof(raw));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_OQSPROVIDER_KEM_LEN_FIELD + lt + q->sk_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Encapsulation (header). */
PQH_STATUS pqh_oqsprovider_kem_encaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk) {
    PQH_KEM_COMP_ID ids[2];
    const PQH_KEM_COMP_META *m0, *m1;
    PQH_STATUS ret;

    if (!len_is(pk, pqh_kem_comp_meta(p->classical)->pk_len)) {
        pqh_log_debug("kem/oqsprovider", "public key: length field is not the classical public "
                                         "key's length");
        return PQH_ERROR;
    }
    wire_order(p, ids);
    m0 = pqh_kem_comp_meta(ids[0]);
    m1 = pqh_kem_comp_meta(ids[1]);
    pk += PQH_OQSPROVIDER_KEM_LEN_FIELD;
    ret = pqh_comp_kem_encaps(ids[0], ct, ss, pk);
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_encaps(ids[1], ct + m0->ct_len, ss + m0->ss_len, pk + m0->pk_len);
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, m0->ss_len + m1->ss_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Decapsulation (header). */
PQH_STATUS pqh_oqsprovider_kem_decaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ss,
                                      const uint8_t *ct, const uint8_t *sk) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical), *q = pqh_kem_comp_meta(p->pq);
    const size_t lt = trad_sk_len(p->classical);
    const int pq_first = p->order == PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST;
    const uint8_t *sk_t = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? q->sk_len : 0);
    const uint8_t *sk_q = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD + (pq_first ? 0 : lt);
    const uint8_t *ct_t = ct + (pq_first ? q->ct_len : 0), *ct_q = ct + (pq_first ? 0 : t->ct_len);
    uint8_t *ss_t = ss + (pq_first ? q->ss_len : 0), *ss_q = ss + (pq_first ? 0 : t->ss_len);
    uint8_t raw[TRAD_SK_MAX];
    PQH_STATUS ret = PQH_ERROR;

    if (!len_is(sk, lt)) {
        pqh_log_debug("kem/oqsprovider", "secret key: length field is not the classical secret "
                                         "key's length");
    } else {
        ret = trad_sk_decode(p->classical, raw, sk_t);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->classical, ss_t, ct_t, raw);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->pq, ss_q, ct_q, sk_q);
    }
    PQH_MEM_cleanse(raw, sizeof(raw));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, t->ss_len + q->ss_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/**
 * Appends a component's part of a value to a layout.
 *
 * @param p the algorithm's parameters
 * @param id the component
 * @param value the value
 * @param[in,out] out the layout
 */
static void layout_part(const PQH_OQSPROVIDER_KEM_PARAMS *p, PQH_KEM_COMP_ID id,
                        PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
    PQH_EC_CURVE curve;
    int classical = id == p->classical, ec = classical && ec_curve(id, &curve);

    switch (value) {
    case PQH_KEM_VALUE_PK:
        pqh_kem_layout_add(out, id, classical ? "classical pk" : "PQ pk", m->pk_len);
        break;
    case PQH_KEM_VALUE_CT:
        pqh_kem_layout_add(out, id, classical ? "classical ct (ephemeral pk)" : "PQ ct", m->ct_len);
        break;
    case PQH_KEM_VALUE_SS:
        pqh_kem_layout_add(out, id, classical ? "classical ss" : "PQ ss", m->ss_len);
        break;
    default:
        pqh_kem_layout_add(out, id,
                           ec          ? "classical sk (ECPrivateKey with public key)"
                           : classical ? "classical sk"
                                       : "PQ sk",
                           classical ? trad_sk_len(id) : m->sk_len);
        break;
    }
}

/* Layout (header). */
void pqh_oqsprovider_kem_layout(const PQH_OQSPROVIDER_KEM_PARAMS *p, PQH_KEM_VALUE value,
                                PQH_KEM_LAYOUT *out) {
    PQH_KEM_COMP_ID ids[2];

    wire_order(p, ids);
    if (value == PQH_KEM_VALUE_PK) {
        pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE, "length of classical pk",
                           PQH_OQSPROVIDER_KEM_LEN_FIELD);
    } else if (value == PQH_KEM_VALUE_SK) {
        pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE, "length of classical sk",
                           PQH_OQSPROVIDER_KEM_LEN_FIELD);
    }
    layout_part(p, ids[0], value, out);
    layout_part(p, ids[1], value, out);
}
