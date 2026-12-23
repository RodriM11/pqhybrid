/* SPDX-License-Identifier: Apache-2.0 */

/* RandomScalar of draft-irtf-cfrg-hybrid-kems (section 4.2), as pqhybrid defines it for the
 * classical components used as nominal groups: the private key derived from a 32-byte seed, and
 * its public key (docs/constructions/kem/cfrg_hybrid_kems_12.md).
 *
 *   stream = SHAKE256("pqhybrid:RandomScalar:" || component name || seed)
 *   XDH:  the private key is the first Nsk bytes of the stream (X25519: 32, X448: 56).
 *   ECDH: the private key is the first Nsk-byte block of the stream, read big-endian, in
 *         [1, n-1] (P-256: 32 bytes, P-384: 48), at most PQH_RANDOM_SCALAR_MAX_BLOCKS blocks.
 *
 * The public key, when asked for, is computed from the private key by the component (pk_from_sk).
 * Internal; not installed. */

#ifndef PQH_RANDOM_SCALAR_H
#define PQH_RANDOM_SCALAR_H

#include "../../common/component_kem/component_kem.h"

/* Length of the seed. */
#define PQH_RANDOM_SCALAR_SEED_LEN 32

/* Most blocks read for an ECDH private key before failing. */
#define PQH_RANDOM_SCALAR_MAX_BLOCKS 256

/* Source of the successive candidate blocks: writes the next len bytes of the stream. */
typedef PQH_STATUS (*pqh_random_scalar_source)(void *state, uint8_t *out, size_t len);

/**
 * Derives a classical component's key pair from a seed.
 *
 * @param id the component: X25519, X448, ECDH-P256 or ECDH-P384
 * @param seed seed, PQH_RANDOM_SCALAR_SEED_LEN bytes
 * @param[out] sk private key, the component's sk_len bytes; cleansed on failure
 * @param[out] pk public key, the component's pk_len bytes; NULL to compute only sk
 * @return PQH_SUCCESS; PQH_ERR_UNSUPPORTED for another component; PQH_ERROR if no valid ECDH
 *         scalar is found within PQH_RANDOM_SCALAR_MAX_BLOCKS blocks, or if SHAKE256 or the
 *         component fails.
 */
PQH_INTERNAL PQH_STATUS pqh_random_scalar(PQH_KEM_COMP_ID id, const uint8_t *seed, uint8_t *sk,
                                          uint8_t *pk);

/**
 * The selection step of pqh_random_scalar() on any source of blocks: the first block that is a
 * valid private key of the component (XDH: the first block). Separate so that tests can feed
 * blocks that are rejected.
 *
 * @param id the component: X25519, X448, ECDH-P256 or ECDH-P384
 * @param source the source of blocks
 * @param state its state
 * @param[out] sk private key, the component's sk_len bytes; cleansed on failure
 * @param[out] pk public key, the component's pk_len bytes; NULL to compute only sk
 * @return As pqh_random_scalar().
 */
PQH_INTERNAL PQH_STATUS pqh_random_scalar_select(PQH_KEM_COMP_ID id,
                                                 pqh_random_scalar_source source, void *state,
                                                 uint8_t *sk, uint8_t *pk);

#endif /* PQH_RANDOM_SCALAR_H */
