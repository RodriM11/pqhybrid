/* SPDX-License-Identifier: Apache-2.0 */

/* HQC-KEM groups for TLS 1.3; see tls_hqckem_03.h. */

#include "tls_hqckem_03.h"

/**
 * The components present, in wire order: HQC, ML-KEM, X25519/X448.
 *
 * @param p the algorithm's components
 * @param[out] comp the components, PQH_KEM_CONCAT_MAX entries
 * @return The number of components, 1 to 3.
 */
static size_t wire_order(const PQH_TLS_HQCKEM_03_PARAMS *p, PQH_KEM_COMP_ID comp[3]) {
    size_t n = 0;

    comp[n++] = p->hqc;
    if (p->has_mlkem) {
        comp[n++] = p->mlkem;
    }
    if (p->has_classical) {
        comp[n++] = p->classical;
    }
    return n;
}

/* Key generation (header). */
PQH_STATUS pqh_tls_hqckem_03_keypair(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_keypair(comp, n, pk, sk);
}

/* Encapsulation (header). */
PQH_STATUS pqh_tls_hqckem_03_encaps(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                    const uint8_t *pk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_encaps(comp, n, ct, ss, pk);
}

/* Decapsulation (header). */
PQH_STATUS pqh_tls_hqckem_03_decaps(const PQH_TLS_HQCKEM_03_PARAMS *p, uint8_t *ss,
                                    const uint8_t *ct, const uint8_t *sk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_decaps(comp, n, ss, ct, sk);
}

/* Layout (header). */
void pqh_tls_hqckem_03_layout(const PQH_TLS_HQCKEM_03_PARAMS *p, PQH_KEM_VALUE value,
                              PQH_KEM_LAYOUT *out) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    pqh_kem_concat_layout(comp, n, value, out);
}
