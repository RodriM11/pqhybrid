/* SPDX-License-Identifier: Apache-2.0 */

/* Composite ML-DSA of RFC 10073; see rfc10073.h. Expanded keys and the message representative are
 * bounded stack temporaries, cleansed after use. */

#include <string.h>

#include "rfc10073.h"

#include "common/log.h"
#include "common/rand/rand.h"

/* Bounds of the component sizes this construction handles (ML-DSA-87, P-384). */
#define MLDSA_PK_MAX 2592
#define MLDSA_SK_MAX 4896
#define TRAD_SK_MAX  48

/* Prefix (section 2.2): "CompositeAlgorithmSignatures2025" in ASCII. */
static const uint8_t prefix[] = "CompositeAlgorithmSignatures2025";
#define PREFIX_LEN (sizeof(prefix) - 1)

/* Longest M': Prefix, Label, len(ctx), ctx, PH(M). */
#define MP_MAX                                                                                     \
    (PREFIX_LEN + PQH_RFC10073_LABEL_MAX + 1 + PQH_RFC10073_CTX_STR_MAX + PQH_HASH_MAX_LEN)

/**
 * The curve whose ECPrivateKey (RFC 5915) frames the traditional private key.
 *
 * @param id the traditional component
 * @param[out] curve the curve, for ECDSA P-256/P-384
 * @return 1 for ECDSA, 0 for a component whose private key is used raw (Ed25519).
 */
static int ec_curve(PQH_SIG_COMP_ID id, PQH_EC_CURVE *curve) {
    switch (id) {
    case PQH_COMP_ECDSA_P256_SHA256:
        *curve = PQH_EC_P256;
        return 1;
    case PQH_COMP_ECDSA_P384_SHA384:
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
 * @return Its raw private-key length, or its ECPrivateKey's for ECDSA.
 */
static size_t trad_sk_len(PQH_SIG_COMP_ID id) {
    PQH_EC_CURVE curve;

    return ec_curve(id, &curve) ? pqh_ec_private_key_len(curve) : pqh_sig_comp_meta(id)->sk_len;
}

/**
 * Builds the message representative (section 3.2): M' = Prefix || Label || len(ctx) || ctx ||
 * PH(M).
 *
 * @param p the algorithm's parameters
 * @param[out] mp M', MP_MAX bytes
 * @param[out] mp_len its length
 * @param m message; may be NULL if mlen is 0
 * @param mlen message length
 * @param ctx context string; may be NULL if ctxlen is 0
 * @param ctxlen context length, at most PQH_RFC10073_CTX_STR_MAX
 * @return PQH_SUCCESS, or PQH_ERROR for a label longer than PQH_RFC10073_LABEL_MAX, a context
 *         longer than PQH_RFC10073_CTX_STR_MAX or a hash failure.
 */
static PQH_STATUS message_representative(const PQH_RFC10073_PARAMS *p, uint8_t *mp, size_t *mp_len,
                                         const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                         size_t ctxlen) {
    size_t n = 0;

    if (p->label_len > PQH_RFC10073_LABEL_MAX || ctxlen > PQH_RFC10073_CTX_STR_MAX) {
        return PQH_ERROR;
    }
    memcpy(mp, prefix, PREFIX_LEN);
    n += PREFIX_LEN;
    memcpy(mp + n, p->label, p->label_len);
    n += p->label_len;
    mp[n++] = (uint8_t)ctxlen;
    if (ctxlen > 0) {
        memcpy(mp + n, ctx, ctxlen);
        n += ctxlen;
    }
    if (pqh_hash(p->prehash, mp + n, m, mlen) != PQH_SUCCESS) {
        return PQH_ERROR;
    }
    *mp_len = n + pqh_hash_len(p->prehash);
    return PQH_SUCCESS;
}

/* Key generation (header). */
PQH_STATUS pqh_rfc10073_keypair(const PQH_RFC10073_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(p->pq);
    uint8_t sk_m[MLDSA_SK_MAX], sk_t[TRAD_SK_MAX];
    PQH_EC_CURVE curve;
    PQH_STATUS ret = pqh_randombytes(sk, PQH_RFC10073_SEED_LEN);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_sig_keypair_from_seed(p->pq, pk, sk_m, sk);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_sig_keypair(p->classical, pk + m->pk_len, sk_t);
    }
    if (ret == PQH_SUCCESS) {
        if (ec_curve(p->classical, &curve)) {
            pqh_ec_private_key_encode(curve, sk + PQH_RFC10073_SEED_LEN, sk_t);
        } else {
            memcpy(sk + PQH_RFC10073_SEED_LEN, sk_t, pqh_sig_comp_meta(p->classical)->sk_len);
        }
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(sk_t, sizeof(sk_t));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_RFC10073_SEED_LEN + trad_sk_len(p->classical));
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Signature generation (header). */
PQH_STATUS pqh_rfc10073_sign(const PQH_RFC10073_PARAMS *p, uint8_t *sig, size_t *sig_len,
                             const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen,
                             const uint8_t *sk) {
    const size_t len_pq = pqh_sig_comp_meta(p->pq)->sig_max_len;
    uint8_t pk_m[MLDSA_PK_MAX], sk_m[MLDSA_SK_MAX], sk_t[TRAD_SK_MAX], mp[MP_MAX];
    size_t mp_len = 0, len_m = 0, len_t = 0;
    PQH_EC_CURVE curve;
    PQH_STATUS ret = PQH_SUCCESS, ret_m, ret_t;

    if (ec_curve(p->classical, &curve)) {
        ret = pqh_ec_private_key_decode(curve, sk_t, sk + PQH_RFC10073_SEED_LEN);
        if (ret != PQH_SUCCESS) {
            pqh_log_debug("sig/rfc10073", "private key: unexpected ECPrivateKey encoding");
        }
    } else {
        memcpy(sk_t, sk + PQH_RFC10073_SEED_LEN, pqh_sig_comp_meta(p->classical)->sk_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = message_representative(p, mp, &mp_len, m, mlen, ctx, ctxlen);
    }
    if (ret == PQH_SUCCESS) { /* the ML-DSA key pair of the seed (section 3.2, step 3) */
        ret = pqh_comp_sig_keypair_from_seed(p->pq, pk_m, sk_m, sk);
    }
    if (ret == PQH_SUCCESS) {
        /* both signatures are always computed, whichever fails (section 3.2, step 4) */
        ret_m = pqh_comp_sig_sign(p->pq, sig, &len_m, mp, mp_len, p->label, p->label_len, sk_m);
        ret_t = pqh_comp_sig_sign(p->classical, sig + len_pq, &len_t, mp, mp_len, NULL, 0, sk_t);
        ret = (ret_m == PQH_SUCCESS && ret_t == PQH_SUCCESS && len_m == len_pq) ? PQH_SUCCESS
                                                                                : PQH_ERROR;
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(sk_t, sizeof(sk_t));
    PQH_MEM_cleanse(mp, sizeof(mp));
    if (ret != PQH_SUCCESS) {
        *sig_len = 0;
        return PQH_ERROR;
    }
    *sig_len = len_pq + len_t;
    return PQH_SUCCESS;
}

/* Signature verification (header). */
PQH_STATUS pqh_rfc10073_verify(const PQH_RFC10073_PARAMS *p, const uint8_t *m, size_t mlen,
                               const uint8_t *sig, size_t sig_len, const uint8_t *ctx,
                               size_t ctxlen, const uint8_t *pk) {
    const PQH_SIG_COMP_META *pm = pqh_sig_comp_meta(p->pq), *pt = pqh_sig_comp_meta(p->classical);
    uint8_t mp[MP_MAX];
    size_t mp_len = 0;
    PQH_STATUS ret_m, ret_t;

    /* mldsaSig has a fixed length; tradSig is the rest (section 4.3) */
    if (sig_len < pm->sig_max_len + pt->sig_min_len ||
        sig_len > pm->sig_max_len + pt->sig_max_len) {
        pqh_log_debug("sig/rfc10073", "signature length %zu out of range", sig_len);
        return PQH_ERR_VERIFY;
    }
    if (message_representative(p, mp, &mp_len, m, mlen, ctx, ctxlen) != PQH_SUCCESS) {
        return PQH_ERROR;
    }
    /* both components are verified, though the spec allows stopping at the first failure */
    ret_m =
        pqh_comp_sig_verify(p->pq, mp, mp_len, sig, pm->sig_max_len, p->label, p->label_len, pk);
    ret_t = pqh_comp_sig_verify(p->classical, mp, mp_len, sig + pm->sig_max_len,
                                sig_len - pm->sig_max_len, NULL, 0, pk + pm->pk_len);
    if (ret_m == PQH_SUCCESS && ret_t == PQH_SUCCESS) {
        return PQH_SUCCESS;
    }
    if ((ret_m != PQH_SUCCESS && ret_m != PQH_ERR_VERIFY) ||
        (ret_t != PQH_SUCCESS && ret_t != PQH_ERR_VERIFY)) {
        return PQH_ERROR;
    }
    return PQH_ERR_VERIFY;
}

/* Layout (header). */
void pqh_rfc10073_layout(const PQH_RFC10073_PARAMS *p, PQH_SIG_VALUE value, PQH_LAYOUT *out) {
    const PQH_SIG_COMP_META *pm = pqh_sig_comp_meta(p->pq), *pt = pqh_sig_comp_meta(p->classical);
    PQH_EC_CURVE curve;
    int ec = ec_curve(p->classical, &curve);

    switch (value) {
    case PQH_SIG_VALUE_PK:
        pqh_sig_layout_add(out, p->pq, "mldsaPK", pm->pk_len, pm->pk_len);
        pqh_sig_layout_add(out, p->classical, "tradPK", pt->pk_len, pt->pk_len);
        break;
    case PQH_SIG_VALUE_SK:
        pqh_sig_layout_add(out, p->pq, "mldsaSeed", PQH_RFC10073_SEED_LEN, PQH_RFC10073_SEED_LEN);
        pqh_sig_layout_add(out, p->classical, ec ? "tradSK (ECPrivateKey)" : "tradSK",
                           trad_sk_len(p->classical), trad_sk_len(p->classical));
        break;
    default:
        pqh_sig_layout_add(out, p->pq, "mldsaSig", pm->sig_max_len, pm->sig_max_len);
        pqh_sig_layout_add(out, p->classical, ec ? "tradSig (DER)" : "tradSig", pt->sig_min_len,
                           pt->sig_max_len);
        break;
    }
}
