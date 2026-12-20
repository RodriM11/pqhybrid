/* SPDX-License-Identifier: Apache-2.0 */

/* Uniform API of KEM components (docs/DESIGN.md, sections 7.3-7.4). Internal; not installed.
 *
 * Every KEM component, classical or PQ, is reached through pqh_comp_kem_table, generated from
 * components.def and the backend declarations: entry i is the implementation of component i by
 * the backend configured for its role, or NULL if the component is not in this build. */

#ifndef PQH_COMPONENT_KEM_H
#define PQH_COMPONENT_KEM_H

#include "../components/components.h"

/* A backend's implementation of one KEM component. `h` carries the backend's data for the
 * component and is passed to every function. keypair_from_seed is NULL when the backend does
 * not implement it (section 7.3.2). Functions may assume valid, non-NULL arguments of the
 * component's sizes; the dispatch below checks them and cleanses secret outputs on failure. */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    PQH_STATUS (*encaps)(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS (*decaps)(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    const void *h;
} PQH_COMP_KEM_IMPL;

PQH_INTERNAL extern const PQH_COMP_KEM_IMPL *const pqh_comp_kem_table[PQH_KEM_COMP__COUNT + 1];

/* 1 if the component is in this build. */
PQH_INTERNAL int pqh_comp_kem_available(PQH_KEM_COMP_ID id);

/* All functions return PQH_ERR_UNSUPPORTED for a component not in this build (or, for
 * keypair_from_seed, whose backend does not implement it), PQH_ERR_INVALID_ARG for NULL
 * buffers and PQH_ERR_NOT_INIT before PQH_init(). On failure, sk and ss are cleansed. */
PQH_INTERNAL PQH_STATUS pqh_comp_kem_keypair(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk);
PQH_INTERNAL PQH_STATUS pqh_comp_kem_keypair_from_seed(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                                       const uint8_t *seed);
PQH_INTERNAL PQH_STATUS pqh_comp_kem_encaps(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss,
                                            const uint8_t *pk);
PQH_INTERNAL PQH_STATUS pqh_comp_kem_decaps(PQH_KEM_COMP_ID id, uint8_t *ss, const uint8_t *ct,
                                            const uint8_t *sk);

#endif /* PQH_COMPONENT_KEM_H */
