/* SPDX-License-Identifier: Apache-2.0 */

/* RFC 10024 hybrid groups for TLS 1.3; see rfc10024.h. */

#include "rfc10024.h"

/**
 * The components in wire order: ML-KEM first for X25519, the ECDH part first for NIST curves.
 *
 * @param p the algorithm's components
 * @param[out] comp the two components, in wire order
 */
static void wire_order(const PQH_RFC10024_PARAMS *p, PQH_KEM_COMP_ID comp[2]) {
    int classical_first = pqh_kem_comp_meta(p->classical)->family == PQH_FAMILY_ECDH;

    comp[0] = classical_first ? p->classical : p->pq;
    comp[1] = classical_first ? p->pq : p->classical;
}

/* Key generation (header). */
PQH_STATUS pqh_rfc10024_keypair(const PQH_RFC10024_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    PQH_KEM_COMP_ID comp[2];

    wire_order(p, comp);
    return pqh_kem_concat_keypair(comp, 2, pk, sk);
}

/* Encapsulation (header). */
PQH_STATUS pqh_rfc10024_encaps(const PQH_RFC10024_PARAMS *p, uint8_t *ct, uint8_t *ss,
                               const uint8_t *pk) {
    PQH_KEM_COMP_ID comp[2];

    wire_order(p, comp);
    return pqh_kem_concat_encaps(comp, 2, ct, ss, pk);
}

/* Decapsulation (header). */
PQH_STATUS pqh_rfc10024_decaps(const PQH_RFC10024_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk) {
    PQH_KEM_COMP_ID comp[2];

    wire_order(p, comp);
    return pqh_kem_concat_decaps(comp, 2, ss, ct, sk);
}

/* Layout (header). */
void pqh_rfc10024_layout(const PQH_RFC10024_PARAMS *p, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    PQH_KEM_COMP_ID comp[2];

    wire_order(p, comp);
    pqh_kem_concat_layout(comp, 2, value, out);
}
