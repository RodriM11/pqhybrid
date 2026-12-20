/* SPDX-License-Identifier: Apache-2.0 */

/* SLH-DSA (FIPS 205, pure SLH-DSA), SHA2 and SHAKE parameter sets of categories 1, 3 and 5, small
 * (s) and fast (f), through OpenSSL >= 3.5 (docs/DESIGN.md, sections 7.2 and 7.4). Keys are the
 * FIPS 205 public key (PK.seed || PK.root) and private key (SK.seed || SK.prf || PK.seed ||
 * PK.root); the seed of keypair_from_seed is SK.seed || SK.prf || PK.seed (3n bytes), as for
 * slh_keygen_internal. Signing is hedged (a random opt_rand) and takes a context string of up to
 * 255 bytes. The operations are those of sig_pq_openssl.c. Compiled when OpenSSL is the PQ
 * backend, or for the interop tests (PQH_INTEROP_PQ). */

#include "sig_pq_openssl.h"

#if defined(PQH_BUILD_PQ_OPENSSL)

#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_128S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_128S, slh_dsa_sha2_128s, "SLH-DSA-SHA2-128s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_128F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_128F, slh_dsa_sha2_128f, "SLH-DSA-SHA2-128f")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_192S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_192S, slh_dsa_sha2_192s, "SLH-DSA-SHA2-192s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_192F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_192F, slh_dsa_sha2_192f, "SLH-DSA-SHA2-192f")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_256S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_256S, slh_dsa_sha2_256s, "SLH-DSA-SHA2-256s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_256F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHA2_256F, slh_dsa_sha2_256f, "SLH-DSA-SHA2-256f")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_128S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_128S, slh_dsa_shake_128s, "SLH-DSA-SHAKE-128s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_128F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_128F, slh_dsa_shake_128f, "SLH-DSA-SHAKE-128f")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_192S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_192S, slh_dsa_shake_192s, "SLH-DSA-SHAKE-192s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_192F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_192F, slh_dsa_shake_192f, "SLH-DSA-SHAKE-192f")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_256S)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_256S, slh_dsa_shake_256s, "SLH-DSA-SHAKE-256s")
#endif
#if defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_256F)
PQH_OSSL_PQ_SIG_ENTRY(SLH_DSA_SHAKE_256F, slh_dsa_shake_256f, "SLH-DSA-SHAKE-256f")
#endif

#endif

typedef int pqh_sig_slhdsa_openssl_nonempty; /* ISO C forbids an empty translation unit */
