/* SPDX-License-Identifier: Apache-2.0 */

/* Uniform API of signature components (docs/DESIGN.md, sections 7.3-7.4). Internal; not
 * installed. Same structure as component_kem.h. */

#ifndef PQH_COMPONENT_SIG_H
#define PQH_COMPONENT_SIG_H

#include "../components/components.h"

/* A backend's implementation of one signature component. Functions may assume valid,
 * non-NULL arguments: the dispatch checks them, rejects a non-empty context for components
 * without CTX_STR and signature lengths outside [sig_min_len, sig_max_len], and cleanses
 * secret outputs on failure. sign sets *sig_len, at most sig_max_len. verify returns
 * PQH_SUCCESS or PQH_ERR_VERIFY, and PQH_ERROR only for an internal failure. */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    /* clang-format 18 mislays multi-line function-pointer members */
    /* clang-format off */
    PQH_STATUS (*sign)(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                       size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    PQH_STATUS (*verify)(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                         size_t sig_len, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    /* clang-format on */
    const void *h;
} PQH_COMP_SIG_IMPL;

PQH_INTERNAL extern const PQH_COMP_SIG_IMPL *const pqh_comp_sig_table[PQH_SIG_COMP__COUNT + 1];

/* 1 if the component is in this build. */
PQH_INTERNAL int pqh_comp_sig_available(PQH_SIG_COMP_ID id);

/* As for KEM components. ctx may be NULL only when ctxlen is 0; m may be NULL only when mlen is
 * 0. On failure, sign cleanses sig (sig_max_len bytes) and sets *sig_len to 0. */
PQH_INTERNAL PQH_STATUS pqh_comp_sig_keypair(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk);
PQH_INTERNAL PQH_STATUS pqh_comp_sig_keypair_from_seed(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                                       const uint8_t *seed);
PQH_INTERNAL PQH_STATUS pqh_comp_sig_sign(PQH_SIG_COMP_ID id, uint8_t *sig, size_t *sig_len,
                                          const uint8_t *m, size_t mlen, const uint8_t *ctx,
                                          size_t ctxlen, const uint8_t *sk);
PQH_INTERNAL PQH_STATUS pqh_comp_sig_verify(PQH_SIG_COMP_ID id, const uint8_t *m, size_t mlen,
                                            const uint8_t *sig, size_t sig_len, const uint8_t *ctx,
                                            size_t ctxlen, const uint8_t *pk);

#endif /* PQH_COMPONENT_SIG_H */
