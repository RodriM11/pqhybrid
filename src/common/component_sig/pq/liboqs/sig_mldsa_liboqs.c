/* SPDX-License-Identifier: Apache-2.0 */

/* ML-DSA-44/65/87 (FIPS 204, pure ML-DSA) through liboqs >= 0.17.0 (docs/DESIGN.md, sections 7.2
 * and 7.4): keys as in FIPS 204 (expanded private key), context strings, hedged signing, no seed
 * key generation (liboqs 0.17.0 has none for ML-DSA). The operations are those of sig_liboqs.c;
 * an entry exists only if the installed liboqs enables the algorithm. */

#include "sig_liboqs.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_44)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_44)
PQH_LIBOQS_SIG(ML_DSA_44, ml_dsa_44, ml_dsa_44, "ML-DSA-44")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_65)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_65)
PQH_LIBOQS_SIG(ML_DSA_65, ml_dsa_65, ml_dsa_65, "ML-DSA-65")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_DSA_87)) &&                            \
    defined(OQS_ENABLE_SIG_ml_dsa_87)
PQH_LIBOQS_SIG(ML_DSA_87, ml_dsa_87, ml_dsa_87, "ML-DSA-87")
#endif

#endif

typedef int pqh_sig_mldsa_liboqs_nonempty; /* ISO C forbids an empty translation unit */
