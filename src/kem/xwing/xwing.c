/* SPDX-License-Identifier: Apache-2.0 */

/* X-Wing; see xwing.h. Temporaries holding expanded keys are on the stack (bounded, per call)
 * and cleansed. */

#include <string.h>

#include "xwing.h"

#include "common/rand/rand.h"
#include "common/symmetric/symmetric.h"

/* XWingLabel (draft-connolly-cfrg-xwing-kem-11, section 5.3): the six bytes "\./" "/^\". */
static const uint8_t xwing_label[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

/* Largest component sizes used here: ML-KEM-768 and X25519 (PQH_XWING_CHECK). */
#define MLKEM_PK 1184
#define MLKEM_SK 2400
#define MLKEM_CT 1088
#define X_LEN    32

/**
 * Expands the seed (expandDecapsulationKey): SHAKE256(seed, 96) gives the ML-KEM-768 seed d || z,
 * from which the ML-KEM key pair is generated, and the X25519 private key sk_X, whose public key
 * is X25519(sk_X, 9).
 *
 * @param p the algorithm's components
 * @param seed secret key, 32 bytes
 * @param[out] pk_m ML-KEM encapsulation key, 1184 bytes
 * @param[out] sk_m ML-KEM decapsulation key (expanded), 2400 bytes
 * @param[out] pk_x X25519 public key, 32 bytes
 * @param[out] sk_x X25519 private key, 32 bytes
 * @return PQH_SUCCESS, or PQH_ERROR if SHAKE256 or a component fails.
 */
static PQH_STATUS expand(const PQH_XWING_PARAMS *p, const uint8_t *seed, uint8_t *pk_m,
                         uint8_t *sk_m, uint8_t *pk_x, uint8_t *sk_x) {
    uint8_t expanded[96];
    PQH_STATUS ret = pqh_shake256(expanded, sizeof(expanded), seed, PQH_XWING_SEED_LEN);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair_from_seed(p->pq, pk_m, sk_m, expanded);
    }
    if (ret == PQH_SUCCESS) {
        for (size_t i = 0; i < X_LEN; i++) {
            sk_x[i] = expanded[64 + i];
        }
        ret = pqh_comp_kem_pk_from_sk(p->classical, pk_x, sk_x);
    }
    PQH_MEM_cleanse(expanded, sizeof(expanded));
    return ret;
}

/**
 * The combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel).
 *
 * @param[out] ss shared secret, 32 bytes
 * @param ss_m ML-KEM shared secret, 32 bytes
 * @param ss_x X25519 shared secret, 32 bytes
 * @param ct_x X25519 ciphertext (ephemeral public key), 32 bytes
 * @param pk_x X25519 public key of the recipient, 32 bytes
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS combine(uint8_t *ss, const uint8_t *ss_m, const uint8_t *ss_x,
                          const uint8_t *ct_x, const uint8_t *pk_x) {
    uint8_t in[32 + 3 * X_LEN + sizeof(xwing_label)];
    PQH_STATUS ret;

    memcpy(in, ss_m, 32);
    memcpy(in + 32, ss_x, X_LEN);
    memcpy(in + 32 + X_LEN, ct_x, X_LEN);
    memcpy(in + 32 + 2 * X_LEN, pk_x, X_LEN);
    memcpy(in + 32 + 3 * X_LEN, xwing_label, sizeof(xwing_label));
    ret = pqh_sha3_256(ss, in, sizeof(in));
    PQH_MEM_cleanse(in, sizeof(in));
    return ret;
}

/* Key generation (header). */
PQH_STATUS pqh_xwing_keypair(const PQH_XWING_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    uint8_t sk_m[MLKEM_SK], sk_x[X_LEN];
    PQH_STATUS ret = pqh_randombytes(sk, PQH_XWING_SEED_LEN);

    if (ret == PQH_SUCCESS) {
        ret = expand(p, sk, pk, sk_m, pk + MLKEM_PK, sk_x);
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(sk_x, sizeof(sk_x));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, PQH_XWING_SEED_LEN);
    }
    return ret;
}

/* Encapsulation (header). */
PQH_STATUS pqh_xwing_encaps(const PQH_XWING_PARAMS *p, uint8_t *ct, uint8_t *ss,
                            const uint8_t *pk) {
    uint8_t ss_m[32], ss_x[X_LEN];
    PQH_STATUS ret = pqh_comp_kem_encaps(p->pq, ct, ss_m, pk);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_encaps(p->classical, ct + MLKEM_CT, ss_x, pk + MLKEM_PK);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(ss, ss_m, ss_x, ct + MLKEM_CT, pk + MLKEM_PK);
    }
    PQH_MEM_cleanse(ss_m, sizeof(ss_m));
    PQH_MEM_cleanse(ss_x, sizeof(ss_x));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
    }
    return ret;
}

/* Decapsulation (header). */
PQH_STATUS pqh_xwing_decaps(const PQH_XWING_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                            const uint8_t *sk) {
    uint8_t pk_m[MLKEM_PK], sk_m[MLKEM_SK], pk_x[X_LEN], sk_x[X_LEN], ss_m[32], ss_x[X_LEN];
    PQH_STATUS ret = expand(p, sk, pk_m, sk_m, pk_x, sk_x);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->pq, ss_m, ct, sk_m);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->classical, ss_x, ct + MLKEM_CT, sk_x);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(ss, ss_m, ss_x, ct + MLKEM_CT, pk_x);
    }
    PQH_MEM_cleanse(sk_m, sizeof(sk_m));
    PQH_MEM_cleanse(sk_x, sizeof(sk_x));
    PQH_MEM_cleanse(ss_m, sizeof(ss_m));
    PQH_MEM_cleanse(ss_x, sizeof(ss_x));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
    }
    return ret;
}

/* Layout (header). */
void pqh_xwing_layout(const PQH_XWING_PARAMS *p, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *x = pqh_kem_comp_meta(p->classical);

    switch (value) {
    case PQH_KEM_VALUE_PK:
        pqh_kem_layout_add(out, p->pq, "pk_M", m->pk_len);
        pqh_kem_layout_add(out, p->classical, "pk_X", x->pk_len);
        break;
    case PQH_KEM_VALUE_CT:
        pqh_kem_layout_add(out, p->pq, "ct_M", m->ct_len);
        pqh_kem_layout_add(out, p->classical, "ct_X", x->ct_len);
        break;
    case PQH_KEM_VALUE_SS:
        pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE, "ss (SHA3-256 combiner)", 32);
        break;
    default:
        pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE, "seed (expanded into both component keys)",
                           PQH_XWING_SEED_LEN);
        break;
    }
}
