/* SPDX-License-Identifier: Apache-2.0 */

/* SLH-DSA (FIPS 205, pure SLH-DSA), SHA2 and SHAKE parameter sets of categories 1, 3 and 5, small
 * (s) and fast (f), through liboqs >= 0.17.0 (OQS_SIG_slh_dsa_pure_*; docs/DESIGN.md, sections
 * 7.2 and 7.4): keys as in FIPS 205, context strings, hedged signing, no seed key generation
 * (liboqs 0.17.0 has none for SLH-DSA). The operations are those of sig_liboqs.c; an entry exists
 * only if the installed liboqs enables the algorithm. */

#include "sig_liboqs.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_128S)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128s)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_128S, slh_dsa_sha2_128s, slh_dsa_pure_sha2_128s, "SLH-DSA-SHA2-128s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_128F)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_128f)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_128F, slh_dsa_sha2_128f, slh_dsa_pure_sha2_128f, "SLH-DSA-SHA2-128f")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_192S)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192s)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_192S, slh_dsa_sha2_192s, slh_dsa_pure_sha2_192s, "SLH-DSA-SHA2-192s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_192F)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_192f)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_192F, slh_dsa_sha2_192f, slh_dsa_pure_sha2_192f, "SLH-DSA-SHA2-192f")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_256S)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256s)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_256S, slh_dsa_sha2_256s, slh_dsa_pure_sha2_256s, "SLH-DSA-SHA2-256s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHA2_256F)) &&                    \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_sha2_256f)
PQH_LIBOQS_SIG(SLH_DSA_SHA2_256F, slh_dsa_sha2_256f, slh_dsa_pure_sha2_256f, "SLH-DSA-SHA2-256f")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_128S)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128s)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_128S, slh_dsa_shake_128s, slh_dsa_pure_shake_128s,
               "SLH-DSA-SHAKE-128s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_128F)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_128f)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_128F, slh_dsa_shake_128f, slh_dsa_pure_shake_128f,
               "SLH-DSA-SHAKE-128f")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_192S)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192s)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_192S, slh_dsa_shake_192s, slh_dsa_pure_shake_192s,
               "SLH-DSA-SHAKE-192s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_192F)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_192f)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_192F, slh_dsa_shake_192f, slh_dsa_pure_shake_192f,
               "SLH-DSA-SHAKE-192f")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_256S)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256s)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_256S, slh_dsa_shake_256s, slh_dsa_pure_shake_256s,
               "SLH-DSA-SHAKE-256s")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SLH_DSA_SHAKE_256F)) &&                   \
    defined(OQS_ENABLE_SIG_slh_dsa_pure_shake_256f)
PQH_LIBOQS_SIG(SLH_DSA_SHAKE_256F, slh_dsa_shake_256f, slh_dsa_pure_shake_256f,
               "SLH-DSA-SHAKE-256f")
#endif

#endif

typedef int pqh_sig_slhdsa_liboqs_nonempty; /* ISO C forbids an empty translation unit */
