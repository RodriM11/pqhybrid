/* SPDX-License-Identifier: Apache-2.0 */

/* Generic concatenation hybrids of RFC 9954; see rfc9954.h. */

#include "rfc9954.h"

/**
 * The components present, in wire order: ML-KEM, the other PQ KEM, the EC group.
 *
 * @param p the algorithm's components
 * @param[out] comp the components, PQH_KEM_CONCAT_MAX entries
 * @return The number of components, 2 or 3.
 */
static size_t wire_order(const PQH_RFC9954_PARAMS *p, PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX]) {
    size_t n = 0;

    if (p->has_mlkem) {
        comp[n++] = p->mlkem;
    }
    comp[n++] = p->pq;
    if (p->has_classical) {
        comp[n++] = p->classical;
    }
    return n;
}

/* Key generation (header). */
PQH_STATUS pqh_rfc9954_keypair(const PQH_RFC9954_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_keypair(comp, n, pk, sk);
}

/* Encapsulation (header). */
PQH_STATUS pqh_rfc9954_encaps(const PQH_RFC9954_PARAMS *p, uint8_t *ct, uint8_t *ss,
                              const uint8_t *pk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_encaps(comp, n, ct, ss, pk);
}

/* Decapsulation (header). */
PQH_STATUS pqh_rfc9954_decaps(const PQH_RFC9954_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                              const uint8_t *sk) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    return pqh_kem_concat_decaps(comp, n, ss, ct, sk);
}

/* Layout (header). */
void pqh_rfc9954_layout(const PQH_RFC9954_PARAMS *p, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    PQH_KEM_COMP_ID comp[PQH_KEM_CONCAT_MAX];
    size_t n = wire_order(p, comp);

    pqh_kem_concat_layout(comp, n, value, out);
}
