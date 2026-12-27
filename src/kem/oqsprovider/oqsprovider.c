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

/* Where the classical and the PQ part of a value are, from its start (after the length field,
 * for the keys): the first component at 0, the second right after it. */
typedef struct {
    size_t classical, pq;
} PARTS;

/**
 * Locates the two parts of a value.
 *
 * @param p the algorithm's parameters (its order)
 * @param classical_len length of the classical part
 * @param pq_len length of the PQ part
 * @return The offset of each part.
 */
static PARTS parts(const PQH_OQSPROVIDER_KEM_PARAMS *p, size_t classical_len, size_t pq_len) {
    PARTS at;

    if (p->order == PQH_OQSPROVIDER_KEM_ORDER_PQ_FIRST) {
        at.pq = 0;
        at.classical = pq_len;
    } else {
        at.classical = 0;
        at.pq = classical_len;
    }
    return at;
}

/* Key generation (header). */
PQH_STATUS pqh_oqsprovider_kem_keypair(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *pk,
                                       uint8_t *sk) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical), *q = pqh_kem_comp_meta(p->pq);
    const size_t t_sk_len = trad_sk_len(p->classical);
    const PARTS pk_at = parts(p, t->pk_len, q->pk_len), sk_at = parts(p, t_sk_len, q->sk_len);
    uint8_t *pk_parts = pk + PQH_OQSPROVIDER_KEM_LEN_FIELD;
    uint8_t *sk_parts = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD;
    uint8_t *t_pk = pk_parts + pk_at.classical, *t_sk = sk_parts + sk_at.classical;
    uint8_t raw[TRAD_SK_MAX];
    PQH_EC_CURVE curve;
    PQH_STATUS ret;

    /* 1. the classical key pair: its public key in place, its raw secret key aside */
    ret = pqh_comp_kem_keypair(p->classical, t_pk, raw);
    /* 2. the PQ key pair, both keys in place */
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair(p->pq, pk_parts + pk_at.pq, sk_parts + sk_at.pq);
    }
    if (ret == PQH_SUCCESS) {
        /* 3. the length fields: the classical parts' lengths */
        put_len(pk, t->pk_len);
        put_len(sk, t_sk_len);
        /* 4. the classical secret key: an ECPrivateKey with the public key, or raw */
        if (ec_curve(p->classical, &curve)) {
            pqh_ec_private_key_with_pk_encode(curve, t_sk, raw, t_pk);
        } else {
            memcpy(t_sk, raw, t->sk_len);
        }
    }
    PQH_MEM_cleanse(raw, sizeof(raw));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_OQSPROVIDER_KEM_LEN_FIELD + t_sk_len + q->sk_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Encapsulation (header). */
PQH_STATUS pqh_oqsprovider_kem_encaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical), *q = pqh_kem_comp_meta(p->pq);
    const PARTS pk_at = parts(p, t->pk_len, q->pk_len), ct_at = parts(p, t->ct_len, q->ct_len),
                ss_at = parts(p, t->ss_len, q->ss_len);
    const uint8_t *pk_parts = pk + PQH_OQSPROVIDER_KEM_LEN_FIELD;
    PQH_STATUS ret;

    /* 1. the length field */
    if (!len_is(pk, t->pk_len)) {
        pqh_log_debug("kem/oqsprovider", "public key: length field is not the classical public "
                                         "key's length");
        return PQH_ERROR;
    }
    /* 2. each component to its part of the public key, into its parts of ct and ss */
    ret = pqh_comp_kem_encaps(p->classical, ct + ct_at.classical, ss + ss_at.classical,
                              pk_parts + pk_at.classical);
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_encaps(p->pq, ct + ct_at.pq, ss + ss_at.pq, pk_parts + pk_at.pq);
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, t->ss_len + q->ss_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Decapsulation (header). */
PQH_STATUS pqh_oqsprovider_kem_decaps(const PQH_OQSPROVIDER_KEM_PARAMS *p, uint8_t *ss,
                                      const uint8_t *ct, const uint8_t *sk) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical), *q = pqh_kem_comp_meta(p->pq);
    const size_t t_sk_len = trad_sk_len(p->classical);
    const PARTS sk_at = parts(p, t_sk_len, q->sk_len), ct_at = parts(p, t->ct_len, q->ct_len),
                ss_at = parts(p, t->ss_len, q->ss_len);
    const uint8_t *sk_parts = sk + PQH_OQSPROVIDER_KEM_LEN_FIELD;
    uint8_t raw[TRAD_SK_MAX];
    PQH_STATUS ret = PQH_ERROR;

    /* 1. the length field, then the classical secret key, decoded to its raw form */
    if (!len_is(sk, t_sk_len)) {
        pqh_log_debug("kem/oqsprovider", "secret key: length field is not the classical secret "
                                         "key's length");
    } else {
        ret = trad_sk_decode(p->classical, raw, sk_parts + sk_at.classical);
    }
    /* 2. each component on its part of the ciphertext, into its part of the shared secret */
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->classical, ss + ss_at.classical, ct + ct_at.classical, raw);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->pq, ss + ss_at.pq, ct + ct_at.pq, sk_parts + sk_at.pq);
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

    if (id == p->pq) {
        static const char *const pq[PQH_KEM_VALUE__COUNT] = {"PQ pk", "PQ ct", "PQ ss", "PQ sk"};
        const size_t len[PQH_KEM_VALUE__COUNT] = {m->pk_len, m->ct_len, m->ss_len, m->sk_len};

        pqh_kem_layout_add(out, id, pq[value], len[value]);
    } else if (value == PQH_KEM_VALUE_PK) {
        pqh_kem_layout_add(out, id, "classical pk", m->pk_len);
    } else if (value == PQH_KEM_VALUE_CT) {
        pqh_kem_layout_add(out, id, "classical ct (ephemeral pk)", m->ct_len);
    } else if (value == PQH_KEM_VALUE_SS) {
        pqh_kem_layout_add(out, id, "classical ss", m->ss_len);
    } else if (ec_curve(id, &curve)) {
        pqh_kem_layout_add(out, id, "classical sk (ECPrivateKey with public key)",
                           pqh_ec_private_key_with_pk_len(curve));
    } else {
        pqh_kem_layout_add(out, id, "classical sk", m->sk_len);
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
