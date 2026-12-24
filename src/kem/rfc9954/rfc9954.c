/* SPDX-License-Identifier: Apache-2.0 */

/* Generic concatenation hybrids of RFC 9954; see rfc9954.h. */

#include "rfc9954.h"

/* Key generation (header). */
PQH_STATUS pqh_rfc9954_keypair(const PQH_RFC9954_PARAMS *p, uint8_t *pk, uint8_t *sk) {
    return pqh_kem_concat_keypair(p->components, p->n, pk, sk);
}

/* Encapsulation (header). */
PQH_STATUS pqh_rfc9954_encaps(const PQH_RFC9954_PARAMS *p, uint8_t *ct, uint8_t *ss,
                              const uint8_t *pk) {
    return pqh_kem_concat_encaps(p->components, p->n, ct, ss, pk);
}

/* Decapsulation (header). */
PQH_STATUS pqh_rfc9954_decaps(const PQH_RFC9954_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                              const uint8_t *sk) {
    return pqh_kem_concat_decaps(p->components, p->n, ss, ct, sk);
}

/* Layout (header). */
void pqh_rfc9954_layout(const PQH_RFC9954_PARAMS *p, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    pqh_kem_concat_layout(p->components, p->n, value, out);
}
