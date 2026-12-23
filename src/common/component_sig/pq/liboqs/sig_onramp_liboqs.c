/* SPDX-License-Identifier: Apache-2.0 */

/* Round 3 candidates of NIST's additional signatures process (MAYO, SNOVA, UOV, QR-UOV, SQIsign,
 * FAEST, MQOM, SDitH), one parameter set each at categories 3 and 5, through liboqs >= 0.17.0
 * (docs/DESIGN.md, sections 7.1 and 7.4): keys and signatures as liboqs implements them, no
 * context string (the component layer rejects a non-empty one, and liboqs's _with_ctx_str
 * functions accept only an empty one), no seed key generation. The operations are those of
 * sig_liboqs.c; an entry exists only if the installed liboqs enables the algorithm. */

#include "sig_liboqs.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_MAYO_3)) && defined(OQS_ENABLE_SIG_mayo_3)
PQH_LIBOQS_SIG(MAYO_3, mayo_3, mayo_3, "MAYO-3")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_MAYO_5)) && defined(OQS_ENABLE_SIG_mayo_5)
PQH_LIBOQS_SIG(MAYO_5, mayo_5, mayo_5, "MAYO-5")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SNOVA_III_K)) &&                          \
    defined(OQS_ENABLE_SIG_snova_SNOVA_III_K)
PQH_LIBOQS_SIG(SNOVA_III_K, snova_iii_k, snova_SNOVA_III_K, "SNOVA_III_K")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SNOVA_V_K)) &&                            \
    defined(OQS_ENABLE_SIG_snova_SNOVA_V_K)
PQH_LIBOQS_SIG(SNOVA_V_K, snova_v_k, snova_SNOVA_V_K, "SNOVA_V_K")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_OV_III_PKC_SKC)) &&                       \
    defined(OQS_ENABLE_SIG_uov_ov_III_pkc_skc)
PQH_LIBOQS_SIG(OV_III_PKC_SKC, ov_iii_pkc_skc, uov_ov_III_pkc_skc, "OV-III-pkc-skc")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_OV_V_PKC_SKC)) &&                         \
    defined(OQS_ENABLE_SIG_uov_ov_V_pkc_skc)
PQH_LIBOQS_SIG(OV_V_PKC_SKC, ov_v_pkc_skc, uov_ov_V_pkc_skc, "OV-V-pkc-skc")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_QRUOV_3Q31L10_SHAKE)) &&                  \
    defined(OQS_ENABLE_SIG_qruov_3q31L10shake)
PQH_LIBOQS_SIG(QRUOV_3Q31L10_SHAKE, qruov_3q31l10_shake, qruov_3q31L10shake, "QRUOV-3q31L10-shake")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_QRUOV_5Q31L10_SHAKE)) &&                  \
    defined(OQS_ENABLE_SIG_qruov_5q31L10shake)
PQH_LIBOQS_SIG(QRUOV_5Q31L10_SHAKE, qruov_5q31l10_shake, qruov_5q31L10shake, "QRUOV-5q31L10-shake")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SQISIGN_P500_27)) &&                      \
    defined(OQS_ENABLE_SIG_sqisign_p500_27)
PQH_LIBOQS_SIG(SQISIGN_P500_27, sqisign_p500_27, sqisign_p500_27, "SQIsign-p500-27")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SQISIGN_P664_17)) &&                      \
    defined(OQS_ENABLE_SIG_sqisign_p664_17)
PQH_LIBOQS_SIG(SQISIGN_P664_17, sqisign_p664_17, sqisign_p664_17, "SQIsign-p664-17")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_FAEST_EM_192S)) &&                        \
    defined(OQS_ENABLE_SIG_faest_em_192s)
PQH_LIBOQS_SIG(FAEST_EM_192S, faest_em_192s, faest_em_192s, "FAEST-EM-192S")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_FAEST_EM_256S)) &&                        \
    defined(OQS_ENABLE_SIG_faest_em_256s)
PQH_LIBOQS_SIG(FAEST_EM_256S, faest_em_256s, faest_em_256s, "FAEST-EM-256S")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_MQOM3_CAT3_GF2_SHORTER_CT)) &&            \
    defined(OQS_ENABLE_SIG_mqom_mqom3_cat3_gf2_shorter_ct)
PQH_LIBOQS_SIG(MQOM3_CAT3_GF2_SHORTER_CT, mqom3_cat3_gf2_shorter_ct, mqom_mqom3_cat3_gf2_shorter_ct,
               "mqom3_cat3_gf2_shorter_ct")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_MQOM3_CAT5_GF2_SHORTER_CT)) &&            \
    defined(OQS_ENABLE_SIG_mqom_mqom3_cat5_gf2_shorter_ct)
PQH_LIBOQS_SIG(MQOM3_CAT5_GF2_SHORTER_CT, mqom3_cat5_gf2_shorter_ct, mqom_mqom3_cat5_gf2_shorter_ct,
               "mqom3_cat5_gf2_shorter_ct")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SDITH_L3_GF2_SHORT)) &&                   \
    defined(OQS_ENABLE_SIG_sdith_l3_gf2_short)
PQH_LIBOQS_SIG(SDITH_L3_GF2_SHORT, sdith_l3_gf2_short, sdith_l3_gf2_short, "SDitH3-L3-gf2-short")
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_SDITH_L5_GF2_SHORT)) &&                   \
    defined(OQS_ENABLE_SIG_sdith_l5_gf2_short)
PQH_LIBOQS_SIG(SDITH_L5_GF2_SHORT, sdith_l5_gf2_short, sdith_l5_gf2_short, "SDitH3-L5-gf2-short")
#endif

#endif

typedef int pqh_sig_onramp_liboqs_nonempty; /* ISO C forbids an empty translation unit */
