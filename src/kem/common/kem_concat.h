/* SPDX-License-Identifier: Apache-2.0 */

/* Concatenation KEM (docs/DESIGN.md, section 6.3), shared by the TLS constructions that follow
 * RFC 9954 (rfc10024, tls_mlkem_x448_04, tls_hqckem_03, and rfc9954 for pqhybrid-defined
 * combinations): public keys, secret keys, ciphertexts and shared secrets are the components'
 * values concatenated in the wire order the calling construction gives. Internal. */

#ifndef PQH_KEM_CONCAT_H
#define PQH_KEM_CONCAT_H

#include "../../common/component_kem/component_kem.h"
#include "../kem_layout.h"

/* Most components of a spec-defined concatenation (tls_hqckem_03: HQC, ML-KEM and an XDH group),
 * for its fixed arrays; the helpers below take any number. */
#define PQH_KEM_CONCAT_MAX 3

/**
 * Generates a key pair: one key pair per component, written at the component's offset.
 *
 * @param comp the components, in wire order
 * @param n number of components, 1 or more
 * @param[out] pk public key: the components' public keys concatenated
 * @param[out] sk secret key: the components' secret keys concatenated; cleansed on failure
 * @return PQH_SUCCESS, or the first component failure (PQH_ERROR, PQH_ERR_UNSUPPORTED,
 *         PQH_ERR_NOT_INIT).
 */
PQH_INTERNAL PQH_STATUS pqh_kem_concat_keypair(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *pk,
                                               uint8_t *sk);

/**
 * Encapsulates to each component's public key.
 *
 * @param comp the components, in wire order
 * @param n number of components, 1 or more
 * @param[out] ct ciphertext: the components' ciphertexts concatenated
 * @param[out] ss shared secret: the components' shared secrets concatenated; cleansed on failure
 * @param pk public key, as produced by pqh_kem_concat_keypair()
 * @return PQH_SUCCESS, or the first component failure (PQH_ERROR for a public key the component
 *         rejects, e.g. an ML-KEM key failing the FIPS 203 modulus check or an X25519/X448 key
 *         giving an all-zero secret).
 */
PQH_INTERNAL PQH_STATUS pqh_kem_concat_encaps(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *ct,
                                              uint8_t *ss, const uint8_t *pk);

/**
 * Decapsulates each component's ciphertext with its secret key.
 *
 * @param comp the components, in wire order
 * @param n number of components, 1 or more
 * @param[out] ss shared secret: the components' shared secrets concatenated; cleansed on failure
 * @param ct ciphertext, as produced by pqh_kem_concat_encaps()
 * @param sk secret key, as produced by pqh_kem_concat_keypair()
 * @return PQH_SUCCESS, or the first component failure (PQH_ERROR for a ciphertext a component
 *         rejects, e.g. an invalid EC point or an all-zero X25519/X448 secret; the PQ KEMs
 *         reject implicitly and do not fail).
 */
PQH_INTERNAL PQH_STATUS pqh_kem_concat_decaps(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *ss,
                                              const uint8_t *ct, const uint8_t *sk);

/**
 * Describes one value of a concatenation KEM: one part per component, in wire order, named after
 * the component's family (ML-KEM and HQC: ek, ct, ss, dk; XDH: pk, ephemeral pk, ss, sk; ECDH:
 * point, ephemeral point, x-coordinate, scalar d). The secret key is marked pqhybrid-defined.
 *
 * @param comp the components, in wire order
 * @param n number of components
 * @param value the value
 * @param[out] out its layout
 */
PQH_INTERNAL void pqh_kem_concat_layout(const PQH_KEM_COMP_ID *comp, size_t n, PQH_KEM_VALUE value,
                                        PQH_KEM_LAYOUT *out);

#endif /* PQH_KEM_CONCAT_H */
