/* SPDX-License-Identifier: Apache-2.0 */

/* Signature components through liboqs >= 0.17.0 (docs/DESIGN.md, sections 7.1, 7.2 and 7.4): the
 * operations, shared by every algorithm, and one entry per component; see sig_liboqs.h. An entry
 * exists only if the installed liboqs enables the algorithm. */

#include "sig_liboqs.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

/* Passed to liboqs instead of NULL for an empty message. An empty context is passed as NULL, the
 * only form liboqs's _with_ctx_str functions of algorithms without context strings accept. */
static const uint8_t empty = 0;

PQH_STATUS pqh_liboqs_sig_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st = s->keypair(pk, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "keypair", st);
}

PQH_STATUS pqh_liboqs_sig_sign(const void *h, uint8_t *sig, size_t *sig_len, const uint8_t *m,
                               size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const LIBOQS_SIG *s = h;
    OQS_STATUS st =
        s->sign(sig, sig_len, mlen > 0 ? m : &empty, mlen, ctxlen > 0 ? ctx : NULL, ctxlen, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(s->name, "sign", st);
}

PQH_STATUS pqh_liboqs_sig_verify(const void *h, const uint8_t *m, size_t mlen, const uint8_t *sig,
                                 size_t sig_len, const uint8_t *ctx, size_t ctxlen,
                                 const uint8_t *pk) {
    const LIBOQS_SIG *s = h;

    return s->verify(mlen > 0 ? m : &empty, mlen, sig, sig_len, ctxlen > 0 ? ctx : NULL, ctxlen,
                     pk) == OQS_SUCCESS
               ? PQH_SUCCESS
               : PQH_ERR_VERIFY;
}

/* ML-DSA-44/65/87 (FIPS 204, pure ML-DSA): keys as in FIPS 204 (expanded private key), context
 * strings, hedged signing, no seed key generation (liboqs 0.17.0 has none for ML-DSA). */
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

/* SLH-DSA (FIPS 205, pure SLH-DSA, OQS_SIG_slh_dsa_pure_*), SHA2 and SHAKE parameter sets of
 * categories 1, 3 and 5, small (s) and fast (f): keys as in FIPS 205, context strings, hedged
 * signing, no seed key generation (liboqs 0.17.0 has none for SLH-DSA). */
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

/* Round 3 candidates of NIST's additional signatures process (MAYO, SNOVA, UOV, QR-UOV, SQIsign,
 * FAEST, MQOM, SDitH), of which pqhybrid uses one parameter set per scheme at categories 3 and 5
 * (most define several): keys and signatures as
 * liboqs implements them, no context string (the component layer rejects a non-empty one), no
 * seed key generation. */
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

#else
typedef int pqh_sig_liboqs_empty; /* ISO C forbids an empty translation unit */
#endif
