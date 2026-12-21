/* SPDX-License-Identifier: Apache-2.0 */

/* Concatenation KEM; see kem_concat.h. */

#include "kem_concat.h"

/**
 * Total secret-key and shared-secret lengths of the first n components, for cleansing.
 *
 * @param comp the components
 * @param n number of components
 * @param sk_len if true, the secret-key length; otherwise the shared-secret length
 * @return The sum of the lengths.
 */
static size_t total(const PQH_KEM_COMP_ID *comp, size_t n, int sk_len) {
    size_t len = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        len += sk_len ? m->sk_len : m->ss_len;
    }
    return len;
}

/* Concatenated key generation (header). */
PQH_STATUS pqh_kem_concat_keypair(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *pk, uint8_t *sk) {
    size_t o_pk = 0, o_sk = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        PQH_STATUS r = pqh_comp_kem_keypair(comp[i], pk + o_pk, sk + o_sk);

        if (r != PQH_SUCCESS) {
            PQH_MEM_cleanse(sk, total(comp, n, 1));
            return r;
        }
        o_pk += m->pk_len;
        o_sk += m->sk_len;
    }
    return PQH_SUCCESS;
}

/* Concatenated encapsulation (header). */
PQH_STATUS pqh_kem_concat_encaps(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *ct, uint8_t *ss,
                                 const uint8_t *pk) {
    size_t o_pk = 0, o_ct = 0, o_ss = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        PQH_STATUS r = pqh_comp_kem_encaps(comp[i], ct + o_ct, ss + o_ss, pk + o_pk);

        if (r != PQH_SUCCESS) {
            PQH_MEM_cleanse(ss, total(comp, n, 0));
            return r;
        }
        o_pk += m->pk_len;
        o_ct += m->ct_len;
        o_ss += m->ss_len;
    }
    return PQH_SUCCESS;
}

/* Concatenated decapsulation (header). */
PQH_STATUS pqh_kem_concat_decaps(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *ss,
                                 const uint8_t *ct, const uint8_t *sk) {
    size_t o_sk = 0, o_ct = 0, o_ss = 0;

    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        PQH_STATUS r = pqh_comp_kem_decaps(comp[i], ss + o_ss, ct + o_ct, sk + o_sk);

        if (r != PQH_SUCCESS) {
            PQH_MEM_cleanse(ss, total(comp, n, 0));
            return r;
        }
        o_sk += m->sk_len;
        o_ct += m->ct_len;
        o_ss += m->ss_len;
    }
    return PQH_SUCCESS;
}
