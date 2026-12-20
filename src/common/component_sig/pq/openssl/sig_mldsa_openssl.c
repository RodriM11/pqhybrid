/* SPDX-License-Identifier: Apache-2.0 */

/* ML-DSA-44/65/87 (FIPS 204, pure ML-DSA) through OpenSSL >= 3.5 (docs/DESIGN.md, sections 7.2
 * and 7.4). Keys are the FIPS 204 public key and expanded private key; the seed of
 * keypair_from_seed is xi (32 bytes). Signing is hedged and takes a context string of up to 255
 * bytes. The operations are those of sig_pq_openssl.c. Compiled when OpenSSL is the PQ backend,
 * or for the interop tests (PQH_INTEROP_PQ). */

#include "sig_pq_openssl.h"

#if defined(PQH_BUILD_PQ_OPENSSL)

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_44)
PQH_OSSL_PQ_SIG_ENTRY(ML_DSA_44, ml_dsa_44, "ML-DSA-44")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_65)
PQH_OSSL_PQ_SIG_ENTRY(ML_DSA_65, ml_dsa_65, "ML-DSA-65")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_87)
PQH_OSSL_PQ_SIG_ENTRY(ML_DSA_87, ml_dsa_87, "ML-DSA-87")
#endif

#endif

typedef int pqh_sig_mldsa_openssl_nonempty; /* ISO C forbids an empty translation unit */
