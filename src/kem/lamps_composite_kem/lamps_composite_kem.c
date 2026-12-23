/* SPDX-License-Identifier: Apache-2.0 */

/* Composite ML-KEM; see lamps_composite_kem.h. Expanded keys are bounded stack temporaries,
 * cleansed after use. */

#include <string.h>

#include "lamps_composite_kem.h"

#include "common/components/ec_scalar.h"
#include "common/log.h"
#include "common/rand/rand.h"
#include "common/symmetric/symmetric.h"

/* Bounds of the component sizes this construction handles (ML-KEM-1024, P-384). */
#define MLKEM_PK_MAX 1568
#define MLKEM_SK_MAX 3168
#define TRAD_MAX     97

/**
 * The curve whose ECPrivateKey (RFC 5915) frames the traditional private key.
 *
 * @param id the traditional component
 * @param[out] curve the curve, for ECDH P-256/P-384
 * @return 1 for ECDH, 0 for a component whose private key is used raw (X25519, X448).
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
 * Length of tradSK in the composite private key.
 *
 * @param id the traditional component
 * @return Its raw private-key length, plus the ECPrivateKey framing for ECDH.
 */
static size_t trad_sk_len(PQH_KEM_COMP_ID id) {
    PQH_EC_CURVE curve;

    return ec_curve(id, &curve) ? pqh_ec_private_key_len(curve) : pqh_kem_comp_meta(id)->sk_len;
}

/**
 * Encodes the traditional private key as tradSK.
 *
 * @param id the traditional component
 * @param[out] out tradSK, trad_sk_len(id) bytes
 * @param raw the component's private key
 */
static void trad_sk_encode(PQH_KEM_COMP_ID id, uint8_t *out, const uint8_t *raw) {
    PQH_EC_CURVE curve;

    if (ec_curve(id, &curve)) {
        pqh_ec_private_key_encode(curve, out, raw);
    } else {
        memcpy(out, raw, pqh_kem_comp_meta(id)->sk_len);
    }
}

/**
 * Decodes tradSK: for ECDH, checks the exact ECPrivateKey framing and extracts the scalar.
 *
 * @param id the traditional component
 * @param[out] raw the component's private key
 * @param in tradSK, trad_sk_len(id) bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the framing differs.
 */
static PQH_STATUS trad_sk_decode(PQH_KEM_COMP_ID id, uint8_t *raw, const uint8_t *in) {
    PQH_EC_CURVE curve;

    if (ec_curve(id, &curve)) {
        return pqh_ec_private_key_decode(curve, raw, in);
    }
    memcpy(raw, in, pqh_kem_comp_meta(id)->sk_len);
    return PQH_SUCCESS;
}

/**
 * The KEM combiner (section 3.4): SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label).
 *
 * @param p the algorithm's parameters
 * @param[out] ss shared secret, 32 bytes
 * @param ss_m ML-KEM shared secret, 32 bytes
 * @param ss_t traditional shared secret
 * @param ct_t traditional ciphertext
 * @param pk_t traditional public key
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS combine(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *ss, const uint8_t *ss_m,
                          const uint8_t *ss_t, const uint8_t *ct_t, const uint8_t *pk_t) {
    const PQH_KEM_COMP_META *t = pqh_kem_comp_meta(p->classical);
    pqh_sha3_ctx ctx;
    PQH_STATUS ret = pqh_sha3_256_init(&ctx);

    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ss_m, pqh_kem_comp_meta(p->pq)->ss_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ss_t, t->ss_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ct_t, t->ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, pk_t, t->pk_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, p->label, p->label_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_final(&ctx, ss);
    }
    pqh_sha3_release(&ctx);
    return ret;
}

/* Key generation (header). */
PQH_STATUS pqh_lamps_composite_kem_keypair(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *pk,
                                           uint8_t *sk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq);
    uint8_t sk_m[MLKEM_SK_MAX], sk_t[TRAD_MAX];
    PQH_STATUS ret = pqh_randombytes(sk, PQH_LAMPS_COMPOSITE_KEM_SEED_LEN);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair_from_seed(p->pq, pk, sk_m, sk);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair(p->classical, pk + m->pk_len, sk_t);
    }
    if (ret == PQH_SUCCESS) {
        trad_sk_encode(p->classical, sk + PQH_LAMPS_COMPOSITE_KEM_SEED_LEN, sk_t);
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(sk_t, sizeof(sk_t));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_LAMPS_COMPOSITE_KEM_SEED_LEN + trad_sk_len(p->classical));
    }
    return ret;
}

/* Encapsulation (header). */
PQH_STATUS pqh_lamps_composite_kem_encaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *ct,
                                          uint8_t *ss, const uint8_t *pk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq);
    uint8_t ss_m[32], ss_t[TRAD_MAX];
    PQH_STATUS ret = pqh_comp_kem_encaps(p->pq, ct, ss_m, pk);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_encaps(p->classical, ct + m->ct_len, ss_t, pk + m->pk_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(p, ss, ss_m, ss_t, ct + m->ct_len, pk + m->pk_len);
    }
    PQH_MEM_cleanse(ss_m, sizeof(ss_m));
    PQH_MEM_cleanse(ss_t, sizeof(ss_t));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
    }
    return ret;
}

/* Decapsulation (header). */
PQH_STATUS pqh_lamps_composite_kem_decaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *ss,
                                          const uint8_t *ct, const uint8_t *sk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq);
    uint8_t pk_m[MLKEM_PK_MAX], sk_m[MLKEM_SK_MAX];
    uint8_t raw_t[TRAD_MAX], pk_t[TRAD_MAX], ss_m[32], ss_t[TRAD_MAX];
    PQH_STATUS ret = trad_sk_decode(p->classical, raw_t, sk + PQH_LAMPS_COMPOSITE_KEM_SEED_LEN);

    if (ret != PQH_SUCCESS) {
        pqh_log_debug("kem/lamps_composite_kem", "private key: unexpected ECPrivateKey encoding");
    }
    /* (_, mlkemSK) = ML-KEM.KeyGen(mlkemSeed); tradPK from tradSK */
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair_from_seed(p->pq, pk_m, sk_m, sk);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_pk_from_sk(p->classical, pk_t, raw_t);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->pq, ss_m, ct, sk_m);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->classical, ss_t, ct + m->ct_len, raw_t);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(p, ss, ss_m, ss_t, ct + m->ct_len, pk_t);
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(raw_t, sizeof(raw_t));
    PQH_MEM_cleanse(ss_m, sizeof(ss_m));
    PQH_MEM_cleanse(ss_t, sizeof(ss_t));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
    }
    return ret;
}

/* Layout (header). */
void pqh_lamps_composite_kem_layout(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, PQH_KEM_VALUE value,
                                    PQH_KEM_LAYOUT *out) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);

    switch (value) {
    case PQH_KEM_VALUE_PK:
        pqh_kem_layout_add(out, p->pq, "mlkemPK", m->pk_len);
        pqh_kem_layout_add(out, p->classical, "tradPK", t->pk_len);
        break;
    case PQH_KEM_VALUE_CT:
        pqh_kem_layout_add(out, p->pq, "mlkemCT", m->ct_len);
        pqh_kem_layout_add(out, p->classical, "tradCT", t->ct_len);
        break;
    case PQH_KEM_VALUE_SS:
        pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE, "ss (SHA3-256 combiner)", 32);
        break;
    default: {
        PQH_EC_CURVE curve;

        pqh_kem_layout_add(out, p->pq, "mlkemSeed d || z", PQH_LAMPS_COMPOSITE_KEM_SEED_LEN);
        pqh_kem_layout_add(out, p->classical,
                           ec_curve(p->classical, &curve) ? "tradSK (ECPrivateKey)" : "tradSK",
                           trad_sk_len(p->classical));
        break;
    }
    }
}
