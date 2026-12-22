/* SPDX-License-Identifier: Apache-2.0 */

/* ML-KEM/X448 hybrid groups for TLS 1.3; see tls_mlkem_x448_04.h. */

#include "tls_mlkem_x448_04.h"

/* Key generation (header). */
PQH_STATUS pqh_tls_mlkem_x448_04_keypair(const PQH_TLS_MLKEM_X448_04_PARAMS *p, uint8_t *pk,
                                         uint8_t *sk) {
    const PQH_KEM_COMP_ID comp[2] = {p->pq, p->classical};

    return pqh_kem_concat_keypair(comp, 2, pk, sk);
}

/* Encapsulation (header). */
PQH_STATUS pqh_tls_mlkem_x448_04_encaps(const PQH_TLS_MLKEM_X448_04_PARAMS *p, uint8_t *ct,
                                        uint8_t *ss, const uint8_t *pk) {
    const PQH_KEM_COMP_ID comp[2] = {p->pq, p->classical};

    return pqh_kem_concat_encaps(comp, 2, ct, ss, pk);
}

/* Decapsulation (header). */
PQH_STATUS pqh_tls_mlkem_x448_04_decaps(const PQH_TLS_MLKEM_X448_04_PARAMS *p, uint8_t *ss,
                                        const uint8_t *ct, const uint8_t *sk) {
    const PQH_KEM_COMP_ID comp[2] = {p->pq, p->classical};

    return pqh_kem_concat_decaps(comp, 2, ss, ct, sk);
}

/* Layout (header). */
void pqh_tls_mlkem_x448_04_layout(const PQH_TLS_MLKEM_X448_04_PARAMS *p, PQH_KEM_VALUE value,
                                  PQH_KEM_LAYOUT *out) {
    const PQH_KEM_COMP_ID comp[2] = {p->pq, p->classical};

    pqh_kem_concat_layout(comp, 2, value, out);
}
