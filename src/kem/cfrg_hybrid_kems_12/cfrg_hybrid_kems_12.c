/* SPDX-License-Identifier: Apache-2.0 */

/* Generic hybrid KEMs of draft-irtf-cfrg-hybrid-kems-12; see cfrg_hybrid_kems_12.h. Component
 * keys recovered from a seed are bounded stack temporaries, cleansed after use. */

#include <string.h>

#include "cfrg_hybrid_kems_12.h"

#include "common/rand/rand.h"
#include "common/symmetric/symmetric.h"

/* PRG output of the seed format: KEM_PQ.Nseed (64) + Group_T.Nseed (32). */
#define PRG_OUT_LEN (64 + PQH_RANDOM_SCALAR_SEED_LEN)

/* The keys of both components, as a decapsulation needs them. */
typedef struct {
    const uint8_t *ek_pq, *dk_pq, *ek_t, *dk_t;
} KEYS;

/* Storage for the keys recovered from a seed. */
typedef struct {
    uint8_t ek_pq[PQH_CFRG_HYBRID_KEMS_12_PQ_PK_MAX];
    uint8_t dk_pq[PQH_CFRG_HYBRID_KEMS_12_PQ_SK_MAX];
    uint8_t ek_t[PQH_CFRG_HYBRID_KEMS_12_T_PK_MAX];
    uint8_t dk_t[PQH_CFRG_HYBRID_KEMS_12_T_SK_MAX];
} SEED_KEYS;

/**
 * Expands a seed into both component key pairs (expandDecapsKeyG): SHAKE256(seed, 96) gives
 * seed_PQ (64 bytes), for the PQ component's seed key generation, and seed_T (32 bytes), for
 * RandomScalar.
 *
 * @param p the algorithm's components
 * @param seed the seed, PQH_CFRG_HYBRID_KEMS_12_SEED_LEN bytes
 * @param[out] k the four keys; the caller cleanses it
 * @return PQH_SUCCESS, or PQH_ERROR if SHAKE256, RandomScalar or a component fails.
 */
static PQH_STATUS expand(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, const uint8_t *seed,
                         SEED_KEYS *k) {
    uint8_t prg[PRG_OUT_LEN];
    PQH_STATUS ret = pqh_shake256(prg, sizeof(prg), seed, PQH_CFRG_HYBRID_KEMS_12_SEED_LEN);

    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_keypair_from_seed(p->pq, k->ek_pq, k->dk_pq, prg);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_random_scalar(p->classical, prg + 64, k->dk_t, k->ek_t);
    }
    PQH_MEM_cleanse(prg, sizeof(prg));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * Draws a fresh group key pair as the draft does (sk = RandomScalar(random(Group_T.Nseed))), for
 * the key pairs of the expanded format and the ephemeral key of encapsulation.
 *
 * @param p the algorithm's components and parameters
 * @param[out] sk private key, the classical component's sk_len bytes; cleansed on failure
 * @param[out] pk public key, the classical component's pk_len bytes; NULL to draw only sk
 * @return PQH_SUCCESS, or PQH_ERROR if the randomness source or RandomScalar fails.
 */
static PQH_STATUS random_group_key(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, uint8_t *sk,
                                   uint8_t *pk) {
    uint8_t seed[PQH_RANDOM_SCALAR_SEED_LEN];
    PQH_STATUS ret = pqh_randombytes(seed, sizeof(seed));

    if (ret == PQH_SUCCESS) {
        ret = pqh_random_scalar(p->classical, seed, sk, pk);
    }
    PQH_MEM_cleanse(seed, sizeof(seed));
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/**
 * Derives the shared secret with the algorithm's combiner, SHA3-256 over
 * ss_PQ || ss_T || [ct_PQ ||] ct_T || [ek_PQ ||] ek_T || label, the bracketed parts for the
 * universal combiner only.
 *
 * @param p the algorithm's components and parameters
 * @param[out] ss shared secret, 32 bytes
 * @param ss_pq PQ shared secret
 * @param ss_t classical shared secret
 * @param ct ciphertext, ct_PQ || ct_T (ct_PQ read by the universal combiner only)
 * @param ek_pq PQ encapsulation key (read by the universal combiner only)
 * @param ek_t classical public key
 * @return PQH_SUCCESS, or PQH_ERROR if SHA3-256 fails.
 */
static PQH_STATUS combine(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, uint8_t *ss,
                          const uint8_t *ss_pq, const uint8_t *ss_t, const uint8_t *ct,
                          const uint8_t *ek_pq, const uint8_t *ek_t) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);
    int universal = p->combiner == PQH_CFRG_HYBRID_KEMS_12_COMBINER_UNIVERSAL;
    pqh_sha3_ctx ctx;
    PQH_STATUS ret = pqh_sha3_256_init(&ctx);

    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ss_pq, m->ss_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ss_t, t->ss_len);
    }
    if (ret == PQH_SUCCESS && universal) {
        ret = pqh_sha3_update(&ctx, ct, m->ct_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ct + m->ct_len, t->ct_len);
    }
    if (ret == PQH_SUCCESS && universal) {
        ret = pqh_sha3_update(&ctx, ek_pq, m->pk_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, ek_t, t->pk_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, p->label, p->label_len);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_final(&ctx, ss);
    }
    pqh_sha3_release(&ctx);
    return ret == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/* Key pair of a seed (header). */
PQH_STATUS pqh_cfrg_hybrid_kems_12_derive_key_pair(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p,
                                                   const uint8_t *seed, uint8_t *pk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);
    SEED_KEYS k;
    PQH_STATUS ret;

    if (p->key_format != PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED) {
        return PQH_ERR_UNSUPPORTED;
    }
    ret = expand(p, seed, &k);
    if (ret == PQH_SUCCESS) {
        memcpy(pk, k.ek_pq, m->pk_len);
        memcpy(pk + m->pk_len, k.ek_t, t->pk_len);
    }
    PQH_MEM_cleanse(&k, sizeof(k));
    return ret;
}

/* Key generation (header). */
PQH_STATUS pqh_cfrg_hybrid_kems_12_keypair(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, uint8_t *pk,
                                           uint8_t *sk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);
    PQH_STATUS ret;
    size_t sk_len;

    if (p->key_format == PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED) {
        sk_len = PQH_CFRG_HYBRID_KEMS_12_SEED_LEN;
        ret = pqh_randombytes(sk, sk_len);
        if (ret == PQH_SUCCESS) {
            ret = pqh_cfrg_hybrid_kems_12_derive_key_pair(p, sk, pk);
        }
    } else {
        /* sk = dk_PQ || ek_PQ || dk_T || ek_T; pk = ek_PQ || ek_T */
        uint8_t *dk_pq = sk, *ek_pq = sk + m->sk_len;
        uint8_t *dk_t = ek_pq + m->pk_len, *ek_t = dk_t + t->sk_len;

        sk_len = m->sk_len + m->pk_len + t->sk_len + t->pk_len;
        ret = pqh_comp_kem_keypair(p->pq, ek_pq, dk_pq);
        if (ret == PQH_SUCCESS) {
            ret = random_group_key(p, dk_t, ek_t);
        }
        if (ret == PQH_SUCCESS) {
            memcpy(pk, ek_pq, m->pk_len);
            memcpy(pk + m->pk_len, ek_t, t->pk_len);
        }
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, sk_len);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Encapsulation (header). */
PQH_STATUS pqh_cfrg_hybrid_kems_12_encaps(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, uint8_t *ct,
                                          uint8_t *ss, const uint8_t *pk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq);
    uint8_t ss_pq[32], ss_t[PQH_CFRG_HYBRID_KEMS_12_T_SS_MAX],
        sk_e[PQH_CFRG_HYBRID_KEMS_12_T_SK_MAX];
    PQH_STATUS ret = pqh_comp_kem_encaps(p->pq, ct, ss_pq, pk);

    /* prepareEncapsG: sk_E = RandomScalar(random(Nseed)), then the classical component's
     * encapsulation with sk_E as its randomness: ct_T = g^sk_E, ss_T from ek_T^sk_E. */
    if (ret == PQH_SUCCESS) {
        ret = random_group_key(p, sk_e, NULL);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_encaps_derand(p->classical, ct + m->ct_len, ss_t, pk + m->pk_len, sk_e);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(p, ss, ss_pq, ss_t, ct, pk, pk + m->pk_len);
    }
    PQH_MEM_cleanse(ss_pq, sizeof(ss_pq));
    PQH_MEM_cleanse(ss_t, sizeof(ss_t));
    PQH_MEM_cleanse(sk_e, sizeof(sk_e));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Decapsulation (header). */
PQH_STATUS pqh_cfrg_hybrid_kems_12_decaps(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, uint8_t *ss,
                                          const uint8_t *ct, const uint8_t *sk) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);
    uint8_t ss_pq[32], ss_t[PQH_CFRG_HYBRID_KEMS_12_T_SS_MAX];
    SEED_KEYS seed_keys;
    KEYS k;
    PQH_STATUS ret = PQH_SUCCESS;

    if (p->key_format == PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED) {
        ret = expand(p, sk, &seed_keys);
        k = (KEYS){seed_keys.ek_pq, seed_keys.dk_pq, seed_keys.ek_t, seed_keys.dk_t};
    } else {
        k.dk_pq = sk;
        k.ek_pq = sk + m->sk_len;
        k.dk_t = k.ek_pq + m->pk_len;
        k.ek_t = k.dk_t + t->sk_len;
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->pq, ss_pq, ct, k.dk_pq);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_comp_kem_decaps(p->classical, ss_t, ct + m->ct_len, k.dk_t);
    }
    if (ret == PQH_SUCCESS) {
        ret = combine(p, ss, ss_pq, ss_t, ct, k.ek_pq, k.ek_t);
    }
    PQH_MEM_cleanse(&seed_keys, sizeof(seed_keys));
    PQH_MEM_cleanse(ss_pq, sizeof(ss_pq));
    PQH_MEM_cleanse(ss_t, sizeof(ss_t));
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(ss, 32);
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* Layout (header). */
void pqh_cfrg_hybrid_kems_12_layout(const PQH_CFRG_HYBRID_KEMS_12_PARAMS *p, PQH_KEM_VALUE value,
                                    PQH_KEM_LAYOUT *out) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(p->pq), *t = pqh_kem_comp_meta(p->classical);
    int universal = p->combiner == PQH_CFRG_HYBRID_KEMS_12_COMBINER_UNIVERSAL;

    switch (value) {
    case PQH_KEM_VALUE_PK:
        pqh_kem_layout_add(out, p->pq, "ek_PQ", m->pk_len);
        pqh_kem_layout_add(out, p->classical, "ek_T", t->pk_len);
        break;
    case PQH_KEM_VALUE_CT:
        pqh_kem_layout_add(out, p->pq, "ct_PQ", m->ct_len);
        pqh_kem_layout_add(out, p->classical, "ct_T", t->ct_len);
        break;
    case PQH_KEM_VALUE_SS:
        pqh_kem_layout_add(
            out, PQH_KEM_LAYOUT_WHOLE,
            universal ? "ss (SHA3-256, universal combiner)" : "ss (SHA3-256, C2PRI combiner)", 32);
        break;
    default:
        if (p->key_format == PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED) {
            pqh_kem_layout_add(out, PQH_KEM_LAYOUT_WHOLE,
                               "seed (expanded into both component keys)",
                               PQH_CFRG_HYBRID_KEMS_12_SEED_LEN);
        } else {
            out->pqhybrid_defined = 1;
            pqh_kem_layout_add(out, p->pq, "dk_PQ || ek_PQ", m->sk_len + m->pk_len);
            pqh_kem_layout_add(out, p->classical, "dk_T || ek_T", t->sk_len + t->pk_len);
        }
        break;
    }
}
