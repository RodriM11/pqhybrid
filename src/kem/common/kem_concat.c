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

/**
 * Name of a component's part of a value, by the component's family.
 *
 * @param family the component's family
 * @param value the value
 * @return A static string.
 */
static const char *part_name(PQH_FAMILY family, PQH_KEM_VALUE value) {
    static const char *const kem[PQH_KEM_VALUE__COUNT] = {"ek", "ct", "ss", "dk"};
    static const char *const xdh[PQH_KEM_VALUE__COUNT] = {"pk", "ephemeral pk", "ss", "sk"};
    static const char *const ecdh[PQH_KEM_VALUE__COUNT] = {"point", "ephemeral point",
                                                           "x-coordinate", "scalar d"};

    switch (family) {
    case PQH_FAMILY_XDH:
        return xdh[value];
    case PQH_FAMILY_ECDH:
        return ecdh[value];
    default:
        return kem[value];
    }
}

/* Layout of a concatenation (header). */
void pqh_kem_concat_layout(const PQH_KEM_COMP_ID *comp, size_t n, PQH_KEM_VALUE value,
                           PQH_KEM_LAYOUT *out) {
    out->pqhybrid_defined = value == PQH_KEM_VALUE_SK;
    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        const size_t len[PQH_KEM_VALUE__COUNT] = {m->pk_len, m->ct_len, m->ss_len, m->sk_len};

        pqh_kem_layout_add(out, comp[i], part_name(m->family, value), len[value]);
    }
}
