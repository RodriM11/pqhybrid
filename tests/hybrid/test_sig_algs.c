/* SPDX-License-Identifier: Apache-2.0 */

/* Every enabled signature algorithm through the public API (docs/DESIGN.md, section 15.2),
 * checked against an expected-properties table written from the specifications, independently
 * of the construction code:
 *
 *   - sizes: public key, secret key, longest signature, longest context string;
 *   - round trips with no context, a short one and the longest one; a longer context is
 *     rejected; fresh keys and signatures on each call;
 *   - RFC 10073 structure: the message representative M' is rebuilt here (section 3.2; checked
 *     against the examples of appendix D) and each
 *     component's part of the signature verifies with its part of the public key, ML-DSA with
 *     the label as its context;
 *   - verification fails for another message, another context, a byte changed in each
 *     component's part of the signature, a truncated signature, and each component's part of the
 *     signature swapped with that of another signature (both parts must verify);
 *   - a secret key whose ECPrivateKey framing differs is rejected;
 *   - the construction's description of each value (sig_layout.h, drawn in the construction
 *     documents) has the table's components with their lengths, and adds up to the value's
 *     size;
 *   - oqsprovider (oqs-provider's encodings): sizes oqs-provider gives; round trips with the
 *     contexts the PQ scheme takes, and other lengths refused; the signature split here by its
 *     length field, the ECDSA signature verified over the message with the public key's point
 *     and the PQ signature with the context; verification fails for another message or
 *     context, a byte changed in each component signature, the length field changed, a
 *     truncated or extended signature, a component signature from another key pair's signature,
 *     and a public key with another length field; signing fails for a secret key with another
 *     length field, ECPrivateKey framing, or public key inside the ECPrivateKey; the description
 *     of each value has the length field and both components, not pqhybrid-defined;
 *   - composite_parallel_rfc9955 and composite_nested_rfc9955 (pqhybrid-defined, docs/DESIGN.md,
 *     section 6.5): sizes from the components' specifications; round trips as above; M' rebuilt
 *     here with the construction's prefix, the signature split here by its length fields, and
 *     each component signature verified on its own with its part of the public key, ML-DSA with
 *     the label as its context and not without it: in parallel over M', nested over M' followed
 *     by the signature's bytes before the component (and, after the first, not over M' alone);
 *     verification fails for another message or context, a byte changed in each component
 *     signature, each length field one more or one less, a truncated or extended signature, a
 *     component signature taken from another key pair's signature, and two component signatures
 *     swapped; the first component signature taken from another signature under the same key
 *     verifies in parallel and fails nested; the description of each value has the components in
 *     order, length fields included, and every value is pqhybrid-defined.
 *
 * With PQH_TEST_QUICK set (Valgrind), the test checks the construction code, not the components,
 * so it runs one algorithm per configuration: per construction, prehash and sequence of component
 * kinds (same_kind()), the first in the algorithm table whose components are not slow
 * (pqh_test_skip_slow()). The others are left out, and so is a configuration whose algorithms all
 * have a slow component.
 *
 * An enabled algorithm missing from the table fails the test, so that the table follows
 * algorithms.yml. */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "common/component_sig/component_sig.h"
#include "common/symmetric/digest/digest.h"
#include "sig/sig_layout.h"

#define MAX     8192
#define PK_MAX  (512 * 1024) /* UOV-V's public key is 446992 bytes */
#define SIG_MAX 32768

/* Expected properties of one algorithm. */
typedef struct {
    const char *name;
    size_t pk_len, sk_len, sig_len; /* signature: longest */
    PQH_SIG_COMP_ID pq, classical;
    const char *label; /* RFC 10073 Label */
    PQH_HASH_ID prehash;
} EXPECTED;

/* RFC 10073: sizes from section 7 and appendix A (pk = mldsaPK || tradPK with an uncompressed
 * ECDSA point; sk = 32-byte seed || tradSK, an ECPrivateKey of 51 / 64 bytes for P-256 / P-384;
 * longest signature = ML-DSA signature || longest DER ECDSA signature), Label and PH from the
 * table of section 6. */
static const EXPECTED expected[] = {
    {"MLDSA44-Ed25519-SHA512", 1344, 64, 2484, PQH_COMP_ML_DSA_44, PQH_COMP_ED25519,
     "COMPSIG-MLDSA44-Ed25519-SHA512", PQH_HASH_SHA512},
    {"MLDSA44-ECDSA-P256-SHA256", 1377, 83, 2492, PQH_COMP_ML_DSA_44, PQH_COMP_ECDSA_P256_SHA256,
     "COMPSIG-MLDSA44-ECDSA-P256-SHA256", PQH_HASH_SHA256},
    {"MLDSA65-ECDSA-P256-SHA512", 2017, 83, 3381, PQH_COMP_ML_DSA_65, PQH_COMP_ECDSA_P256_SHA256,
     "COMPSIG-MLDSA65-ECDSA-P256-SHA512", PQH_HASH_SHA512},
    {"MLDSA65-ECDSA-P384-SHA512", 2049, 96, 3413, PQH_COMP_ML_DSA_65, PQH_COMP_ECDSA_P384_SHA384,
     "COMPSIG-MLDSA65-ECDSA-P384-SHA512", PQH_HASH_SHA512},
    {"MLDSA65-Ed25519-SHA512", 1984, 64, 3373, PQH_COMP_ML_DSA_65, PQH_COMP_ED25519,
     "COMPSIG-MLDSA65-Ed25519-SHA512", PQH_HASH_SHA512},
    {"MLDSA87-ECDSA-P384-SHA512", 2689, 96, 4731, PQH_COMP_ML_DSA_87, PQH_COMP_ECDSA_P384_SHA384,
     "COMPSIG-MLDSA87-ECDSA-P384-SHA512", PQH_HASH_SHA512},
};

static uint8_t pk[PK_MAX], sk[MAX], sig[SIG_MAX], sig2[SIG_MAX], sig3[SIG_MAX], pk2[PK_MAX],
    sk2[MAX], ctx[256], mp[1024 + SIG_MAX];
static const uint8_t msg[] = "pqhybrid signature algorithm test message";
#define MLEN (sizeof(msg) - 1)

/**
 * Looks an algorithm up in the table.
 *
 * @param name algorithm name
 * @return Its entry, or NULL if absent.
 */
static const EXPECTED *find(const char *name) {
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        if (strcmp(expected[i].name, name) == 0) {
            return &expected[i];
        }
    }
    return NULL;
}

/**
 * Builds the RFC 10073 message representative M' = Prefix || Label || len(ctx) || ctx || PH(M)
 * (section 3.2) into mp.
 *
 * @param e the expected properties
 * @param m message
 * @param mlen message length
 * @param c context string; may be NULL if clen is 0
 * @param clen context length, at most 255
 * @return The length of M'.
 */
static size_t message_representative(const EXPECTED *e, const uint8_t *m, size_t mlen,
                                     const uint8_t *c, size_t clen) {
    static const char prefix[] = "CompositeAlgorithmSignatures2025";
    size_t n = 0, label_len = strlen(e->label);

    memcpy(mp, prefix, 32);
    n += 32;
    memcpy(mp + n, e->label, label_len);
    n += label_len;
    mp[n++] = (uint8_t)clen;
    if (clen > 0) {
        memcpy(mp + n, c, clen);
        n += clen;
    }
    CHECK_EQ_INT(pqh_hash(e->prehash, mp + n, m, mlen), PQH_SUCCESS);
    return n + pqh_hash_len(e->prehash);
}

/**
 * Checks message_representative() against the examples of RFC 10073, appendix D
 * (MLDSA65-ECDSA-P256-SHA512, M = 00 01 ... 09, without and with an 8-byte context).
 */
static void check_representative_examples(void) {
    static const char *const want[2] = {
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44"
        "534136352d45434453412d503235362d534841353132000f89ee1fcb7b0a4f7809d1267a029719004c5a"
        "5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f"
        "903533",
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235434f4d505349472d4d4c44"
        "534136352d45434453412d503235362d5348413531320808130612051626230f89ee1fcb7b0a4f7809d1"
        "267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176f"
        "a20ede8d854c342f903533"};
    static const uint8_t m[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    static const uint8_t c[8] = {0x08, 0x13, 0x06, 0x12, 0x05, 0x16, 0x26, 0x23};
    const EXPECTED *e = find("MLDSA65-ECDSA-P256-SHA512");
    uint8_t expect[512];

    for (size_t i = 0; i < 2; i++) {
        size_t len = pqh_test_unhex(expect, sizeof(expect), want[i]);
        CHECK(message_representative(e, m, sizeof(m), c, i == 0 ? 0 : sizeof(c)) == len);
        CHECK(memcmp(mp, expect, len) == 0);
    }
}

/**
 * Checks each component's part of a signature against its part of the public key over M'.
 *
 * @param e the expected properties
 * @param s signature
 * @param s_len its length
 * @param c context string the signature was made with; may be NULL if clen is 0
 * @param clen its length
 */
static void check_structure(const EXPECTED *e, const uint8_t *s, size_t s_len, const uint8_t *c,
                            size_t clen) {
    const PQH_SIG_COMP_META *pm = pqh_sig_comp_meta(e->pq);
    size_t n = message_representative(e, msg, MLEN, c, clen);

    CHECK(s_len > pm->sig_max_len);
    CHECK_EQ_INT(pqh_comp_sig_verify(e->pq, mp, n, s, pm->sig_max_len, (const uint8_t *)e->label,
                                     strlen(e->label), pk),
                 PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(e->classical, mp, n, s + pm->sig_max_len,
                                     s_len - pm->sig_max_len, NULL, 0, pk + pm->pk_len),
                 PQH_SUCCESS);
    /* ML-DSA does not verify M' without the label as context, nor the message itself */
    CHECK_EQ_INT(pqh_comp_sig_verify(e->pq, mp, n, s, pm->sig_max_len, NULL, 0, pk),
                 PQH_ERR_VERIFY);
    CHECK_EQ_INT(pqh_comp_sig_verify(e->pq, msg, MLEN, s, pm->sig_max_len,
                                     (const uint8_t *)e->label, strlen(e->label), pk),
                 PQH_ERR_VERIFY);
}

/**
 * Checks verification failures: another message or context, a changed byte in each component's
 * part, a truncated signature, and each part swapped with that of another signature.
 *
 * @param s the algorithm
 * @param e the expected properties
 * @param len length of the signature in sig, made over msg with no context
 */
static void check_rejections(const PQH_SIG *s, const EXPECTED *e, size_t len) {
    const PQH_SIG_COMP_META *pm = pqh_sig_comp_meta(e->pq);
    size_t len2 = 0;

    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN - 1, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, (const uint8_t *)"x", 1, pk),
                 PQH_ERR_VERIFY);
    for (size_t at = 0; at < len; at += pm->sig_max_len) { /* one byte in each part */
        sig[at + 10] ^= 0x01;
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
        sig[at + 10] ^= 0x01;
    }
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len - 1, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, pm->sig_max_len, NULL, 0, pk), PQH_ERR_VERIFY);

    /* a signature under another key pair: each of its parts, alone, fails */
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk2, sk2), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk2), PQH_SUCCESS);
    memcpy(sig2 + pm->sig_max_len, sig + pm->sig_max_len, len - pm->sig_max_len);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig2, len, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk2), PQH_SUCCESS);
    memcpy(sig2, sig, pm->sig_max_len);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig2, len2, NULL, 0, pk), PQH_ERR_VERIFY);
}

/**
 * Checks the construction's description of each value against the table.
 *
 * @param e the expected properties
 */
static void check_description(const EXPECTED *e) {
    const PQH_SIG_COMP_META *pm = pqh_sig_comp_meta(e->pq), *pt = pqh_sig_comp_meta(e->classical);
    const size_t total[PQH_SIG_VALUE__COUNT] = {e->pk_len, e->sk_len, e->sig_len};
    const size_t first[PQH_SIG_VALUE__COUNT] = {pm->pk_len, 32, pm->sig_max_len};

    for (int v = 0; v < PQH_SIG_VALUE__COUNT; v++) {
        PQH_LAYOUT layout;

        CHECK_EQ_INT(pqh_sig_layout(e->name, (PQH_SIG_VALUE)v, &layout), PQH_SUCCESS);
        CHECK(layout.count == 2 && !layout.pqhybrid_defined);
        if (layout.count != 2) {
            continue;
        }
        CHECK(layout.part[0].component == (unsigned int)e->pq);
        CHECK(layout.part[1].component == (unsigned int)e->classical);
        CHECK(layout.part[0].content != NULL && layout.part[1].content != NULL);
        CHECK(layout.part[0].min_length == first[v] && layout.part[0].length == first[v]);
        CHECK(layout.part[0].length + layout.part[1].length == total[v]);
        if (v == PQH_SIG_VALUE_SIG) {
            CHECK(layout.part[1].min_length == pt->sig_min_len);
        } else {
            CHECK(layout.part[1].min_length == layout.part[1].length);
        }
    }
    {
        PQH_LAYOUT layout;
        CHECK_EQ_INT(pqh_sig_layout("no such algorithm", PQH_SIG_VALUE_PK, &layout),
                     PQH_ERR_UNSUPPORTED);
        CHECK_EQ_INT(pqh_sig_layout(e->name, PQH_SIG_VALUE__COUNT, &layout), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_sig_layout(e->name, PQH_SIG_VALUE_PK, NULL), PQH_ERR_INVALID_ARG);
    }
}

/* Expected properties of a composite_parallel_rfc9955 or composite_nested_rfc9955 algorithm. */
typedef struct {
    const char *name;
    int nested;                                 /* composite_nested_rfc9955 */
    size_t pk_len, sk_len, sig_len;             /* signature: longest */
    size_t n;                                   /* number of components */
    PQH_SIG_COMP_ID comp[PQH_LAYOUT_MAX_PARTS]; /* components in order */
} COMPOSITE_EXPECTED;

/* composite_parallel_rfc9955 (PARALLEL) and composite_nested_rfc9955 (NESTED): every value is the
 * components' values in order (ECDSA P-384, ML-DSA,
 * the round 3 signature, without the one an algorithm lacks); each component signature is preceded
 * by a 4-byte length, and ML-DSA's private key is expanded. Component sizes: FIPS 204; the round 3
 * submissions (liboqs 0.17.0); SEC 1 and the longest DER ECDSA signature. The label is PQHSIG- and
 * the name; PH is SHA-512. */
#define PARALLEL(name, pk_len, sk_len, sig_len, n, ...)                                            \
    { name, 0, pk_len, sk_len, sig_len, n, __VA_ARGS__ }
#define NESTED(name, pk_len, sk_len, sig_len, n, ...)                                              \
    { name, 1, pk_len, sk_len, sig_len, n, __VA_ARGS__ }
static const COMPOSITE_EXPECTED expected_composite[] = {
    PARALLEL("MLDSA65-MAYO-3-SHA512-PAR", 4938, 4064, 3998, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_MAYO_3}),
    PARALLEL("MLDSA65-SNOVA_III_K-SHA512-PAR", 2864, 4128, 4005, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_SNOVA_III_K}),
    PARALLEL("MLDSA65-OV-III-pkc-skc-SHA512-PAR", 191184, 4064, 3526, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_OV_III_PKC_SKC}),
    PARALLEL("MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR", 36343, 4064, 3960, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    PARALLEL("MLDSA65-SQIsign-p500-27-SHA512-PAR", 2081, 4449, 3623, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_SQISIGN_P500_27}),
    PARALLEL("MLDSA65-FAEST-EM-192S-SHA512-PAR", 2000, 4080, 11191, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_FAEST_EM_192S}),
    PARALLEL("MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR", 2030, 4140, 9249, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    PARALLEL("MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR", 2050, 4240, 11801, 2,
             {PQH_COMP_ML_DSA_65, PQH_COMP_SDITH_L3_GF2_SHORT}),
    PARALLEL("MLDSA87-MAYO-5-SHA512-PAR", 8146, 4936, 5599, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_MAYO_5}),
    PARALLEL("MLDSA87-SNOVA_V_K-SHA512-PAR", 3808, 4992, 5531, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_SNOVA_V_K}),
    PARALLEL("MLDSA87-OV-V-pkc-skc-SHA512-PAR", 449584, 4928, 4910, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_OV_V_PKC_SKC}),
    PARALLEL("MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR", 61108, 4928, 5442, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    PARALLEL("MLDSA87-SQIsign-p664-17-SHA512-PAR", 2761, 5445, 5041, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_SQISIGN_P664_17}),
    PARALLEL("MLDSA87-FAEST-EM-256S-SHA512-PAR", 2656, 4960, 19189, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_FAEST_EM_256S}),
    PARALLEL("MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR", 2696, 5040, 15471, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    PARALLEL("MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR", 2724, 5171, 19782, 2,
             {PQH_COMP_ML_DSA_87, PQH_COMP_SDITH_L5_GF2_SHORT}),
    PARALLEL("ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR", 5035, 4112, 4106, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_MAYO_3}),
    PARALLEL("ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-PAR", 2961, 4176, 4113, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SNOVA_III_K}),
    PARALLEL("ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-PAR", 191281, 4112, 3634, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_OV_III_PKC_SKC}),
    PARALLEL("ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR", 36440, 4112, 4068, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    PARALLEL("ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-PAR", 2178, 4497, 3731, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SQISIGN_P500_27}),
    PARALLEL("ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-PAR", 2097, 4128, 11299, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_FAEST_EM_192S}),
    PARALLEL("ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR", 2127, 4188, 9357, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    PARALLEL("ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR", 2147, 4288, 11909, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SDITH_L3_GF2_SHORT}),
    PARALLEL("ECDSA-P384-MLDSA87-MAYO-5-SHA512-PAR", 8243, 4984, 5707, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_MAYO_5}),
    PARALLEL("ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-PAR", 3905, 5040, 5639, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SNOVA_V_K}),
    PARALLEL("ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-PAR", 449681, 4976, 5018, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_OV_V_PKC_SKC}),
    PARALLEL("ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR", 61205, 4976, 5550, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    PARALLEL("ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-PAR", 2858, 5493, 5149, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SQISIGN_P664_17}),
    PARALLEL("ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-PAR", 2753, 5008, 19297, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_FAEST_EM_256S}),
    PARALLEL("ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR", 2793, 5088, 15579, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    PARALLEL("ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR", 2821, 5219, 19890, 3,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SDITH_L5_GF2_SHORT}),
    PARALLEL("ECDSA-P384-MAYO-3-SHA512-PAR", 3083, 80, 793, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MAYO_3}),
    PARALLEL("ECDSA-P384-SNOVA_III_K-SHA512-PAR", 1009, 144, 800, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SNOVA_III_K}),
    PARALLEL("ECDSA-P384-OV-III-pkc-skc-SHA512-PAR", 189329, 80, 321, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_OV_III_PKC_SKC}),
    PARALLEL("ECDSA-P384-QRUOV-3q31L10-shake-SHA512-PAR", 34488, 80, 755, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    PARALLEL("ECDSA-P384-SQIsign-p500-27-SHA512-PAR", 226, 465, 418, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SQISIGN_P500_27}),
    PARALLEL("ECDSA-P384-FAEST-EM-192S-SHA512-PAR", 145, 96, 7986, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_FAEST_EM_192S}),
    PARALLEL("ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-PAR", 175, 156, 6044, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    PARALLEL("ECDSA-P384-SDitH3-L3-gf2-short-SHA512-PAR", 195, 256, 8596, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SDITH_L3_GF2_SHORT}),
    PARALLEL("ECDSA-P384-MAYO-5-SHA512-PAR", 5651, 88, 1076, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MAYO_5}),
    PARALLEL("ECDSA-P384-SNOVA_V_K-SHA512-PAR", 1313, 144, 1008, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SNOVA_V_K}),
    PARALLEL("ECDSA-P384-OV-V-pkc-skc-SHA512-PAR", 447089, 80, 387, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_OV_V_PKC_SKC}),
    PARALLEL("ECDSA-P384-QRUOV-5q31L10-shake-SHA512-PAR", 58613, 80, 919, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    PARALLEL("ECDSA-P384-SQIsign-p664-17-SHA512-PAR", 266, 597, 518, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SQISIGN_P664_17}),
    PARALLEL("ECDSA-P384-FAEST-EM-256S-SHA512-PAR", 161, 112, 14666, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_FAEST_EM_256S}),
    PARALLEL("ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-PAR", 201, 192, 10948, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    PARALLEL("ECDSA-P384-SDitH3-L5-gf2-short-SHA512-PAR", 229, 323, 15259, 2,
             {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SDITH_L5_GF2_SHORT}),
    NESTED("ECDSA-P384-MLDSA65-SHA512-NEST", 2049, 4080, 3421, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65}),
    NESTED("ECDSA-P384-MLDSA87-SHA512-NEST", 2689, 4944, 4739, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87}),
    NESTED("MLDSA65-MAYO-3-SHA512-NEST", 4938, 4064, 3998, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_MAYO_3}),
    NESTED("MLDSA65-SNOVA_III_K-SHA512-NEST", 2864, 4128, 4005, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_SNOVA_III_K}),
    NESTED("MLDSA65-OV-III-pkc-skc-SHA512-NEST", 191184, 4064, 3526, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_OV_III_PKC_SKC}),
    NESTED("MLDSA65-QRUOV-3q31L10-shake-SHA512-NEST", 36343, 4064, 3960, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    NESTED("MLDSA65-SQIsign-p500-27-SHA512-NEST", 2081, 4449, 3623, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_SQISIGN_P500_27}),
    NESTED("MLDSA65-FAEST-EM-192S-SHA512-NEST", 2000, 4080, 11191, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_FAEST_EM_192S}),
    NESTED("MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-NEST", 2030, 4140, 9249, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    NESTED("MLDSA65-SDitH3-L3-gf2-short-SHA512-NEST", 2050, 4240, 11801, 2,
           {PQH_COMP_ML_DSA_65, PQH_COMP_SDITH_L3_GF2_SHORT}),
    NESTED("MLDSA87-MAYO-5-SHA512-NEST", 8146, 4936, 5599, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_MAYO_5}),
    NESTED("MLDSA87-SNOVA_V_K-SHA512-NEST", 3808, 4992, 5531, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_SNOVA_V_K}),
    NESTED("MLDSA87-OV-V-pkc-skc-SHA512-NEST", 449584, 4928, 4910, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_OV_V_PKC_SKC}),
    NESTED("MLDSA87-QRUOV-5q31L10-shake-SHA512-NEST", 61108, 4928, 5442, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    NESTED("MLDSA87-SQIsign-p664-17-SHA512-NEST", 2761, 5445, 5041, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_SQISIGN_P664_17}),
    NESTED("MLDSA87-FAEST-EM-256S-SHA512-NEST", 2656, 4960, 19189, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_FAEST_EM_256S}),
    NESTED("MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-NEST", 2696, 5040, 15471, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    NESTED("MLDSA87-SDitH3-L5-gf2-short-SHA512-NEST", 2724, 5171, 19782, 2,
           {PQH_COMP_ML_DSA_87, PQH_COMP_SDITH_L5_GF2_SHORT}),
    NESTED("ECDSA-P384-MLDSA65-MAYO-3-SHA512-NEST", 5035, 4112, 4106, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_MAYO_3}),
    NESTED("ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-NEST", 2961, 4176, 4113, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SNOVA_III_K}),
    NESTED("ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-NEST", 191281, 4112, 3634, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_OV_III_PKC_SKC}),
    NESTED("ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-NEST", 36440, 4112, 4068, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    NESTED("ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-NEST", 2178, 4497, 3731, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SQISIGN_P500_27}),
    NESTED("ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-NEST", 2097, 4128, 11299, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_FAEST_EM_192S}),
    NESTED("ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-NEST", 2127, 4188, 9357, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    NESTED("ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-NEST", 2147, 4288, 11909, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65, PQH_COMP_SDITH_L3_GF2_SHORT}),
    NESTED("ECDSA-P384-MLDSA87-MAYO-5-SHA512-NEST", 8243, 4984, 5707, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_MAYO_5}),
    NESTED("ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-NEST", 3905, 5040, 5639, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SNOVA_V_K}),
    NESTED("ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-NEST", 449681, 4976, 5018, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_OV_V_PKC_SKC}),
    NESTED("ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-NEST", 61205, 4976, 5550, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    NESTED("ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-NEST", 2858, 5493, 5149, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SQISIGN_P664_17}),
    NESTED("ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-NEST", 2753, 5008, 19297, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_FAEST_EM_256S}),
    NESTED("ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-NEST", 2793, 5088, 15579, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    NESTED("ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-NEST", 2821, 5219, 19890, 3,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_87, PQH_COMP_SDITH_L5_GF2_SHORT}),
    NESTED("ECDSA-P384-MAYO-3-SHA512-NEST", 3083, 80, 793, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MAYO_3}),
    NESTED("ECDSA-P384-SNOVA_III_K-SHA512-NEST", 1009, 144, 800, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SNOVA_III_K}),
    NESTED("ECDSA-P384-OV-III-pkc-skc-SHA512-NEST", 189329, 80, 321, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_OV_III_PKC_SKC}),
    NESTED("ECDSA-P384-QRUOV-3q31L10-shake-SHA512-NEST", 34488, 80, 755, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_QRUOV_3Q31L10_SHAKE}),
    NESTED("ECDSA-P384-SQIsign-p500-27-SHA512-NEST", 226, 465, 418, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SQISIGN_P500_27}),
    NESTED("ECDSA-P384-FAEST-EM-192S-SHA512-NEST", 145, 96, 7986, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_FAEST_EM_192S}),
    NESTED("ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-NEST", 175, 156, 6044, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MQOM3_CAT3_GF2_SHORTER_CT}),
    NESTED("ECDSA-P384-SDitH3-L3-gf2-short-SHA512-NEST", 195, 256, 8596, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SDITH_L3_GF2_SHORT}),
    NESTED("ECDSA-P384-MAYO-5-SHA512-NEST", 5651, 88, 1076, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MAYO_5}),
    NESTED("ECDSA-P384-SNOVA_V_K-SHA512-NEST", 1313, 144, 1008, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SNOVA_V_K}),
    NESTED("ECDSA-P384-OV-V-pkc-skc-SHA512-NEST", 447089, 80, 387, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_OV_V_PKC_SKC}),
    NESTED("ECDSA-P384-QRUOV-5q31L10-shake-SHA512-NEST", 58613, 80, 919, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_QRUOV_5Q31L10_SHAKE}),
    NESTED("ECDSA-P384-SQIsign-p664-17-SHA512-NEST", 266, 597, 518, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SQISIGN_P664_17}),
    NESTED("ECDSA-P384-FAEST-EM-256S-SHA512-NEST", 161, 112, 14666, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_FAEST_EM_256S}),
    NESTED("ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-NEST", 201, 192, 10948, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MQOM3_CAT5_GF2_SHORTER_CT}),
    NESTED("ECDSA-P384-SDitH3-L5-gf2-short-SHA512-NEST", 229, 323, 15259, 2,
           {PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SDITH_L5_GF2_SHORT}),
};

/* Prefixes of composite_parallel_rfc9955's and composite_nested_rfc9955's M' (docs/DESIGN.md,
 * section 6.5). */
static const char parallel_prefix[] = "pqhybrid-composite-parallel-sigs";
static const char nested_prefix[] = "pqhybrid-composite-strong-nested";

/**
 * Looks a composite algorithm up in its table.
 *
 * @param name algorithm name
 * @return Its entry, or NULL if absent.
 */
static const COMPOSITE_EXPECTED *find_composite(const char *name) {
    for (size_t i = 0; i < sizeof(expected_composite) / sizeof(expected_composite[0]); i++) {
        if (strcmp(expected_composite[i].name, name) == 0) {
            return &expected_composite[i];
        }
    }
    return NULL;
}

/**
 * Builds a composite's M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) into mp, with the
 * construction's prefix, the label being PQHSIG- and the name.
 *
 * @param e the expected properties
 * @param c context string; may be NULL if clen is 0
 * @param clen context length, at most 255
 * @param[out] label the label, 256 bytes
 * @return The length of M'.
 */
static size_t composite_message(const COMPOSITE_EXPECTED *e, const uint8_t *c, size_t clen,
                                char *label) {
    size_t n = 0, label_len;

    snprintf(label, 256, "PQHSIG-%s", e->name);
    label_len = strlen(label);
    CHECK(sizeof(parallel_prefix) - 1 == 32 && sizeof(nested_prefix) - 1 == 32);
    memcpy(mp, e->nested ? nested_prefix : parallel_prefix, 32);
    n += 32;
    memcpy(mp + n, label, label_len);
    n += label_len;
    mp[n++] = (uint8_t)clen;
    if (clen > 0) {
        memcpy(mp + n, c, clen);
        n += clen;
    }
    CHECK_EQ_INT(pqh_hash(PQH_HASH_SHA512, mp + n, msg, MLEN), PQH_SUCCESS);
    return n + 64;
}

/**
 * Splits a composite signature by its length fields.
 *
 * @param e the expected properties
 * @param s signature
 * @param s_len its length
 * @param[out] at where each component's length field starts (n + 1 entries: the last is s_len)
 * @return 1 if the fields delimit n component signatures of valid lengths that end at s_len.
 */
static int composite_split(const COMPOSITE_EXPECTED *e, const uint8_t *s, size_t s_len,
                           size_t *at) {
    size_t o = 0;

    for (size_t i = 0; i < e->n; i++) {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(e->comp[i]);
        size_t len;

        if (s_len - o < 4) {
            return 0;
        }
        len = ((size_t)s[o] << 24) | ((size_t)s[o + 1] << 16) | ((size_t)s[o + 2] << 8) | s[o + 3];
        if (len < m->sig_min_len || len > m->sig_max_len || len > s_len - o - 4) {
            return 0;
        }
        at[i] = o;
        o += 4 + len;
    }
    at[e->n] = o;
    return o == s_len;
}

/**
 * Checks each component signature of a composite signature, on its own, against its part of the
 * public key. In parallel, component i signs M'; nested, M' followed by the signature's bytes
 * before component i (len_1 || sig_1 || ... || len_{i-1} || sig_{i-1}), and then a component
 * after the first does not verify over M' alone.
 *
 * @param e the expected properties
 * @param s signature
 * @param s_len its length
 * @param c context string the signature was made with; may be NULL if clen is 0
 * @param clen its length
 */
static void composite_structure(const COMPOSITE_EXPECTED *e, const uint8_t *s, size_t s_len,
                                const uint8_t *c, size_t clen) {
    char label[256];
    size_t n = composite_message(e, c, clen, label), at[PQH_LAYOUT_MAX_PARTS + 1], o_pk = 0;

    CHECK(composite_split(e, s, s_len, at));
    memcpy(mp + n, s, s_len); /* M' || signature, for the nested messages */
    for (size_t i = 0; i < e->n; i++) {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(e->comp[i]);
        const uint8_t *part = s + at[i] + 4;
        size_t part_len = at[i + 1] - at[i] - 4, signed_len = e->nested ? n + at[i] : n;
        int mldsa = m->family == PQH_FAMILY_MLDSA;
        const uint8_t *lc = mldsa ? (const uint8_t *)label : NULL;
        size_t lc_len = mldsa ? strlen(label) : 0;

        CHECK_EQ_INT(
            pqh_comp_sig_verify(e->comp[i], mp, signed_len, part, part_len, lc, lc_len, pk + o_pk),
            PQH_SUCCESS);
        if (mldsa) { /* not without the label as context */
            CHECK_EQ_INT(
                pqh_comp_sig_verify(e->comp[i], mp, signed_len, part, part_len, NULL, 0, pk + o_pk),
                PQH_ERR_VERIFY);
        }
        if (e->nested && i > 0) { /* nested: not over M' alone */
            CHECK_EQ_INT(
                pqh_comp_sig_verify(e->comp[i], mp, n, part, part_len, lc, lc_len, pk + o_pk),
                PQH_ERR_VERIFY);
        }
        /* nor over the message itself */
        CHECK_EQ_INT(
            pqh_comp_sig_verify(e->comp[i], msg, MLEN, part, part_len, lc, lc_len, pk + o_pk),
            PQH_ERR_VERIFY);
        o_pk += m->pk_len;
    }
}

/**
 * Builds into sig3 the signature in sig with component i's length field and signature replaced
 * by those of the signature in sig2.
 *
 * @param e the expected properties
 * @param len length of the signature in sig
 * @param len2 length of the signature in sig2
 * @param i the component
 * @return The length of the result.
 */
static size_t composite_replace(const COMPOSITE_EXPECTED *e, size_t len, size_t len2, size_t i) {
    size_t at[PQH_LAYOUT_MAX_PARTS + 1], at2[PQH_LAYOUT_MAX_PARTS + 1], o = 0;

    CHECK(composite_split(e, sig, len, at) && composite_split(e, sig2, len2, at2));
    for (size_t j = 0; j < e->n; j++) {
        const uint8_t *src = j == i ? sig2 + at2[j] : sig + at[j];
        size_t part = j == i ? at2[j + 1] - at2[j] : at[j + 1] - at[j];

        memcpy(sig3 + o, src, part);
        o += part;
    }
    return o;
}

/**
 * Checks verification failures of a composite signature: another message or context, a byte
 * changed in each component signature, each length field changed, a truncated or extended
 * signature, a component signature from another key pair, two component signatures swapped. And
 * the difference between the constructions: the first component signature taken from another
 * signature of the same message under the same key pair still verifies in parallel, and does not
 * nested, since the later components signed the original.
 *
 * @param s the algorithm
 * @param e the expected properties
 * @param len length of the signature in sig, made over msg with no context
 */
static void composite_rejections(const PQH_SIG *s, const COMPOSITE_EXPECTED *e, size_t len) {
    size_t at[PQH_LAYOUT_MAX_PARTS + 1], len2 = 0;

    CHECK(composite_split(e, sig, len, at));
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN - 1, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, (const uint8_t *)"x", 1, pk),
                 PQH_ERR_VERIFY);
    for (size_t i = 0; i < e->n; i++) {
        size_t mid = at[i] + 4 + (at[i + 1] - at[i] - 4) / 2;

        sig[mid] ^= 0x01; /* a byte of the component signature */
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
        sig[mid] ^= 0x01;
        sig[at[i] + 3] += 1; /* the length field, one more and one less */
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
        sig[at[i] + 3] -= 2;
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
        sig[at[i] + 3] += 1;
        sig[at[i]] ^= 0x80; /* its highest byte */
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
        sig[at[i]] ^= 0x80;
    }
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len - 1, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[len] = 0;
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len + 1, NULL, 0, pk), PQH_ERR_VERIFY);

    /* the first component signature taken from another signature under the same key pair */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    {
        size_t len3 = composite_replace(e, len, len2, 0);

        if (len3 != len || memcmp(sig3, sig, len) != 0) {
            CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig3, len3, NULL, 0, pk),
                         e->nested ? PQH_ERR_VERIFY : PQH_SUCCESS);
        }
    }

    /* each component signature taken from a signature under another key pair */
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk2, sk2), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk2), PQH_SUCCESS);
    for (size_t i = 0; i < e->n; i++) {
        size_t len3 = composite_replace(e, len, len2, i);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig3, len3, NULL, 0, pk), PQH_ERR_VERIFY);
    }

    /* the first two component signatures swapped: their lengths no longer match, or their
     * components reject them */
    {
        size_t a = at[1] - at[0], b = at[2] - at[1];

        memcpy(sig3, sig + at[1], b);
        memcpy(sig3 + b, sig, a);
        memcpy(sig3 + a + b, sig + at[2], len - at[2]);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig3, len, NULL, 0, pk), PQH_ERR_VERIFY);
    }
}

/**
 * Checks a composite's description of each value against the table.
 *
 * @param e the expected properties
 */
static void composite_description(const COMPOSITE_EXPECTED *e) {
    const size_t total[PQH_SIG_VALUE__COUNT] = {e->pk_len, e->sk_len, e->sig_len};

    for (int v = 0; v < PQH_SIG_VALUE__COUNT; v++) {
        PQH_LAYOUT layout;
        size_t sum = 0;

        CHECK_EQ_INT(pqh_sig_layout(e->name, (PQH_SIG_VALUE)v, &layout), PQH_SUCCESS);
        CHECK(layout.count == e->n && layout.pqhybrid_defined);
        if (layout.count != e->n) {
            continue;
        }
        for (size_t i = 0; i < e->n; i++) {
            const PQH_SIG_COMP_META *m = pqh_sig_comp_meta(e->comp[i]);
            const size_t want[PQH_SIG_VALUE__COUNT] = {m->pk_len, m->sk_len, 4 + m->sig_max_len};
            const size_t want_min = v == PQH_SIG_VALUE_SIG ? 4 + m->sig_min_len : want[v];

            CHECK(layout.part[i].component == (unsigned int)e->comp[i]);
            CHECK(layout.part[i].content != NULL);
            CHECK(layout.part[i].length == want[v] && layout.part[i].min_length == want_min);
            sum += layout.part[i].length;
        }
        CHECK(sum == total[v]);
    }
}

/**
 * Runs every check on one composite algorithm.
 *
 * @param s the algorithm
 * @param e the expected properties
 */
static void test_composite(const PQH_SIG *s, const COMPOSITE_EXPECTED *e) {
    static const size_t clens[] = {0, 16, 255};
    size_t len = 0, len2 = 0;

    CHECK(strcmp(s->construction,
                 e->nested ? "composite_nested_rfc9955" : "composite_parallel_rfc9955") == 0 &&
          s->standard == 0);
    CHECK(s->length_public_key == e->pk_len);
    CHECK(s->length_secret_key == e->sk_len);
    CHECK(s->length_signature == e->sig_len);
    CHECK(s->length_ctx_str_max == 255);
    CHECK(s->length_public_key <= PQH_SIG_MAX_LENGTH_PUBLIC_KEY);
    CHECK(s->length_secret_key <= PQH_SIG_MAX_LENGTH_SECRET_KEY);
    CHECK(s->length_signature <= PQH_SIG_MAX_LENGTH_SIGNATURE);

    CHECK_EQ_INT(PQH_SIG_keypair(s, pk, sk), PQH_SUCCESS);
    for (size_t i = 0; i < sizeof(clens) / sizeof(clens[0]); i++) {
        CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, clens[i], sk), PQH_SUCCESS);
        CHECK(len > 0 && len <= e->sig_len);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, ctx, clens[i], pk), PQH_SUCCESS);
        composite_structure(e, sig, len, ctx, clens[i]);
    }
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, 256, sk), PQH_ERR_INVALID_ARG);

    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK(len != len2 || memcmp(sig, sig2, len) != 0); /* randomised */
    composite_rejections(s, e, len);
    composite_description(e);

    /* fresh keys (composite_rejections() made the second pair) */
    CHECK(memcmp(pk, pk2, e->pk_len) != 0 && memcmp(sk, sk2, e->sk_len) != 0);
}

/**
 * Whether two components are of the same kind for the constructions: the same role, both or
 * neither taking a context string (CTX_STR), both or neither with a variable signature length
 * (VARLEN_SIG), and both ML-DSA, both ECDSA or both of another family (ML-DSA keys and ECDSA
 * keys and signatures are encoded and described differently). ML-DSA-65 and ML-DSA-87 are of
 * the same kind, and so are MAYO-3 and UOV-V.
 *
 * @param a a component
 * @param b another component
 * @return 1 if they are of the same kind, 0 otherwise.
 */
static int same_kind(PQH_SIG_COMP_ID a, PQH_SIG_COMP_ID b) {
    const PQH_SIG_COMP_META *ma = pqh_sig_comp_meta(a), *mb = pqh_sig_comp_meta(b);
    const uint32_t flags = PQH_COMP_F_CTX_STR | PQH_COMP_F_VARLEN_SIG;
    int fa =
        ma->family == PQH_FAMILY_MLDSA || ma->family == PQH_FAMILY_ECDSA ? (int)ma->family : -1;
    int fb =
        mb->family == PQH_FAMILY_MLDSA || mb->family == PQH_FAMILY_ECDSA ? (int)mb->family : -1;

    return ma->role == mb->role && (ma->flags & flags) == (mb->flags & flags) && fa == fb;
}

/**
 * Quick mode's choice of a composite algorithm (file comment): whether a component is slow, or an
 * algorithm already run has the same configuration (construction and component kinds in order;
 * the prehash is SHA-512 throughout). Records the algorithm as run when it is chosen.
 *
 * @param e the expected properties
 * @param[out] same the algorithm already run with the same configuration, or NULL
 * @return 1 to leave the algorithm out, 0 to run it (always 0 outside quick mode).
 */
static int composite_quick_skip(const COMPOSITE_EXPECTED *e, const COMPOSITE_EXPECTED **same) {
    static const COMPOSITE_EXPECTED
        *run[sizeof(expected_composite) / sizeof(expected_composite[0])];
    static size_t n_run = 0;

    *same = NULL;
    if (!pqh_test_quick()) {
        return 0;
    }
    for (size_t i = 0; i < e->n; i++) {
        if (pqh_test_skip_slow(pqh_sig_comp_meta(e->comp[i])->name)) {
            return 1;
        }
    }
    for (size_t r = 0; r < n_run; r++) {
        int eq = run[r]->nested == e->nested && run[r]->n == e->n;
        for (size_t i = 0; eq && i < e->n; i++) {
            eq = same_kind(run[r]->comp[i], e->comp[i]);
        }
        if (eq) {
            *same = run[r];
            return 1;
        }
    }
    if (n_run < sizeof(run) / sizeof(run[0])) {
        run[n_run++] = e;
    }
    return 0;
}

/**
 * Quick mode's choice of an RFC 10073 algorithm: whether one already run has the same
 * configuration (component kinds and prehash). Records the algorithm as run when it is chosen.
 *
 * @param e the expected properties
 * @param[out] same the algorithm already run with the same configuration, or NULL
 * @return 1 to leave the algorithm out, 0 to run it (always 0 outside quick mode).
 */
static int quick_skip(const EXPECTED *e, const EXPECTED **same) {
    static const EXPECTED *run[sizeof(expected) / sizeof(expected[0])];
    static size_t n_run = 0;

    *same = NULL;
    if (!pqh_test_quick()) {
        return 0;
    }
    for (size_t r = 0; r < n_run; r++) {
        if (same_kind(run[r]->pq, e->pq) && same_kind(run[r]->classical, e->classical) &&
            run[r]->prehash == e->prehash) {
            *same = run[r];
            return 1;
        }
    }
    if (n_run < sizeof(run) / sizeof(run[0])) {
        run[n_run++] = e;
    }
    return 0;
}

/* Expected properties of one oqsprovider algorithm. */
typedef struct {
    const char *name;
    size_t pk_len, sk_len, sig_len, ctx_max; /* signature: longest */
    PQH_SIG_COMP_ID classical, pq;
} OQSPROVIDER_EXPECTED;

/* oqs-provider: sizes it gives (tests/vectors/sig/oqsprovider/, written by oqs-provider at commit
 * 9850e3e): pk = 4 + P-384 point (97) + PQ pk; sk = 4 + ECPrivateKey with the public key (167) +
 * PQ sk; longest signature = 4 + longest DER ECDSA signature (104) + PQ signature. Contexts are
 * those of the PQ scheme: ML-DSA's, up to 255 bytes, and none for the round 3 schemes. */
static const OQSPROVIDER_EXPECTED expected_oqsprovider[] = {
    {"p384_mldsa65", 2053, 4203, 3417, 255, PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_ML_DSA_65},
    {"p384_mayo3", 3087, 203, 789, 0, PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_MAYO_3},
    {"p384_snova3k", 1013, 267, 796, 0, PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SNOVA_III_K},
    {"p384_qruov3q31l10shake", 34492, 203, 751, 0, PQH_COMP_ECDSA_P384_SHA384,
     PQH_COMP_QRUOV_3Q31L10_SHAKE},
    {"p384_sqisignp50027", 230, 588, 414, 0, PQH_COMP_ECDSA_P384_SHA384, PQH_COMP_SQISIGN_P500_27},
};

/**
 * Looks an algorithm up in the oqsprovider table.
 *
 * @param name algorithm name
 * @return Its entry, or NULL if absent.
 */
static const OQSPROVIDER_EXPECTED *find_oqsprovider(const char *name) {
    for (size_t i = 0; i < sizeof(expected_oqsprovider) / sizeof(expected_oqsprovider[0]); i++) {
        if (strcmp(expected_oqsprovider[i].name, name) == 0) {
            return &expected_oqsprovider[i];
        }
    }
    return NULL;
}

/**
 * A 4-byte big-endian length field.
 *
 * @param p the field
 * @return Its value.
 */
static size_t be32(const uint8_t *p) {
    return (size_t)p[0] << 24 | (size_t)p[1] << 16 | (size_t)p[2] << 8 | (size_t)p[3];
}

/**
 * Checks the structure of an oqsprovider signature made over msg: the length field gives the
 * ECDSA signature, which verifies over msg with the public key's point; the PQ signature after
 * it verifies over msg with the context and the PQ public key.
 *
 * @param e the expected properties
 * @param s the signature
 * @param s_len its length
 * @param c the context string
 * @param clen its length
 */
static void oqsprovider_structure(const OQSPROVIDER_EXPECTED *e, const uint8_t *s, size_t s_len,
                                  const uint8_t *c, size_t clen) {
    const PQH_SIG_COMP_META *t = pqh_sig_comp_meta(e->classical);
    size_t lt = be32(s);

    CHECK(be32(pk) == t->pk_len && pk[4] == 0x04);
    CHECK(lt >= t->sig_min_len && lt <= t->sig_max_len && 4 + lt < s_len);
    if (!(lt <= t->sig_max_len && 4 + lt < s_len)) {
        return;
    }
    CHECK(s[4] == 0x30); /* DER SEQUENCE */
    CHECK_EQ_INT(pqh_comp_sig_verify(e->classical, msg, MLEN, s + 4, lt, NULL, 0, pk + 4),
                 PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(e->pq, msg, MLEN, s + 4 + lt, s_len - 4 - lt, c, clen,
                                     pk + 4 + t->pk_len),
                 PQH_SUCCESS);
}

/**
 * Checks that verification rejects modified oqsprovider signatures and keys, and signing a
 * secret key whose ECPrivateKey differs.
 *
 * @param s the algorithm
 * @param e the expected properties
 * @param len length of the signature in sig, made over msg with no context
 */
static void oqsprovider_rejections(const PQH_SIG *s, const OQSPROVIDER_EXPECTED *e, size_t len) {
    const size_t lt = be32(sig);
    size_t len2 = 0;

    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN - 1, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    if (e->ctx_max > 0) {
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, (const uint8_t *)"x", 1, pk),
                     PQH_ERR_VERIFY);
    } else {
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, (const uint8_t *)"x", 1, pk),
                     PQH_ERR_UNSUPPORTED);
    }
    sig[4 + lt / 2] ^= 0x01; /* a byte of the ECDSA signature */
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[4 + lt / 2] ^= 0x01;
    sig[len - 1] ^= 0x01; /* a byte of the PQ signature */
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[len - 1] ^= 0x01;
    sig[3] += 1; /* the length field, one more and one less */
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[3] -= 2;
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[3] += 1;
    sig[0] ^= 0x80; /* its highest byte */
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[0] ^= 0x80;
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len - 1, NULL, 0, pk), PQH_ERR_VERIFY);
    sig[len] = 0;
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len + 1, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, 3, NULL, 0, pk), PQH_ERR_VERIFY);

    /* the public key's length field changed */
    pk[3] ^= 0x01;
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, NULL, 0, pk), PQH_ERR_VERIFY);
    pk[3] ^= 0x01;

    /* the ECDSA signature taken from a signature under another key pair */
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk2, sk2), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk2), PQH_SUCCESS);
    {
        const size_t lt2 = be32(sig2), lq = len - 4 - lt;

        memcpy(sig3, sig2, 4 + lt2);
        memcpy(sig3 + 4 + lt2, sig + 4 + lt, lq);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig3, 4 + lt2 + lq, NULL, 0, pk), PQH_ERR_VERIFY);
        /* and the PQ signature */
        memcpy(sig3, sig, 4 + lt);
        memcpy(sig3 + 4 + lt, sig2 + 4 + lt2, len2 - 4 - lt2);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig3, 4 + lt + len2 - 4 - lt2, NULL, 0, pk),
                     PQH_ERR_VERIFY);
    }

    /* the secret key: its length field, the ECPrivateKey's first and last framing byte, and
     * the public key inside it replaced by another key pair's are rejected */
    sk[3] ^= 0x01;
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_ERROR);
    sk[3] ^= 0x01;
    sk[4] ^= 0x01;
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_ERROR);
    sk[4] ^= 0x01;
    sk[4 + 167 - 98] ^= 0x01; /* the BIT STRING's unused-bits byte */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_ERROR);
    sk[4 + 167 - 98] ^= 0x01;
    memcpy(sig3, sk, e->sk_len);
    memcpy(sig3 + 4 + 167 - 97, pk2 + 4, 97);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sig3), PQH_ERROR);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
}

/**
 * Checks an oqsprovider description of each value: the length field, then the classical and the
 * PQ component with their lengths; oqs-provider's encodings, so not pqhybrid-defined.
 *
 * @param e the expected properties
 */
static void oqsprovider_description(const OQSPROVIDER_EXPECTED *e) {
    const PQH_SIG_COMP_META *t = pqh_sig_comp_meta(e->classical), *q = pqh_sig_comp_meta(e->pq);
    const size_t total[PQH_SIG_VALUE__COUNT] = {e->pk_len, e->sk_len, e->sig_len};
    const size_t lt[PQH_SIG_VALUE__COUNT] = {t->pk_len, 167, t->sig_max_len};
    const size_t lq[PQH_SIG_VALUE__COUNT] = {q->pk_len, q->sk_len, q->sig_max_len};

    for (int v = 0; v < PQH_SIG_VALUE__COUNT; v++) {
        PQH_LAYOUT layout;

        CHECK_EQ_INT(pqh_sig_layout(e->name, (PQH_SIG_VALUE)v, &layout), PQH_SUCCESS);
        CHECK(layout.count == 3 && !layout.pqhybrid_defined);
        if (layout.count != 3) {
            continue;
        }
        CHECK(layout.part[0].component == PQH_SIG_LAYOUT_WHOLE && layout.part[0].length == 4);
        CHECK(layout.part[1].component == (unsigned int)e->classical &&
              layout.part[1].length == lt[v]);
        CHECK(layout.part[2].component == (unsigned int)e->pq && layout.part[2].length == lq[v]);
        CHECK(layout.part[0].length + layout.part[1].length + layout.part[2].length == total[v]);
    }
}

/**
 * Runs every check on one oqsprovider algorithm.
 *
 * @param s the algorithm
 * @param e the expected properties
 */
static void test_oqsprovider(const PQH_SIG *s, const OQSPROVIDER_EXPECTED *e) {
    static const size_t clens[] = {0, 16, 255};
    size_t len = 0, len2 = 0;

    CHECK(strcmp(s->construction, "oqsprovider") == 0 && s->standard == 1);
    CHECK(s->length_public_key == e->pk_len);
    CHECK(s->length_secret_key == e->sk_len);
    CHECK(s->length_signature == e->sig_len);
    CHECK(s->length_ctx_str_max == e->ctx_max);
    CHECK(s->length_public_key <= PQH_SIG_MAX_LENGTH_PUBLIC_KEY);
    CHECK(s->length_secret_key <= PQH_SIG_MAX_LENGTH_SECRET_KEY);
    CHECK(s->length_signature <= PQH_SIG_MAX_LENGTH_SIGNATURE);

    CHECK_EQ_INT(PQH_SIG_keypair(s, pk, sk), PQH_SUCCESS);
    CHECK(be32(sk) == 167 && sk[4] == 0x30);
    for (size_t i = 0; i < sizeof(clens) / sizeof(clens[0]); i++) {
        if (clens[i] > e->ctx_max) {
            CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, clens[i], sk),
                         e->ctx_max == 0 ? PQH_ERR_UNSUPPORTED : PQH_ERR_INVALID_ARG);
            continue;
        }
        CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, clens[i], sk), PQH_SUCCESS);
        CHECK(len > 0 && len <= e->sig_len);
        CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, ctx, clens[i], pk), PQH_SUCCESS);
        oqsprovider_structure(e, sig, len, ctx, clens[i]);
    }
    if (e->ctx_max > 0) {
        CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, e->ctx_max + 1, sk),
                     PQH_ERR_INVALID_ARG);
    }
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK(len != len2 || memcmp(sig, sig2, len) != 0); /* ECDSA is randomised */
    oqsprovider_rejections(s, e, len);
    oqsprovider_description(e);

    /* fresh keys */
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk2, sk2), PQH_SUCCESS);
    CHECK(memcmp(pk, pk2, e->pk_len) != 0 && memcmp(sk, sk2, e->sk_len) != 0);
}

/**
 * Runs every check on one algorithm.
 *
 * @param name algorithm name
 */
static void test_alg(const char *name) {
    const EXPECTED *e = find(name);
    const COMPOSITE_EXPECTED *ep = find_composite(name);
    const OQSPROVIDER_EXPECTED *eo = find_oqsprovider(name);
    const COMPOSITE_EXPECTED *ep_same = NULL;
    const EXPECTED *e_same = NULL;
    PQH_SIG *s = PQH_SIG_new(name);
    size_t len = 0, len2 = 0;

    CHECK(s != NULL);
    for (size_t i = 0; i < sizeof(ctx); i++) {
        ctx[i] = (uint8_t)i;
    }
    if (s != NULL && ep != NULL) {
        if (composite_quick_skip(ep, &ep_same)) {
            printf("%s: skipped (quick mode%s%s)\n", name,
                   ep_same ? ": same configuration as " : "",
                   ep_same ? ep_same->name : ": slow component");
        } else {
            test_composite(s, ep);
            printf("%s: ok\n", name);
        }
        PQH_SIG_free(s);
        return;
    }
    if (s != NULL && eo != NULL) {
        static int quick_done = 0;

        /* quick mode: one algorithm whose PQ scheme is not slow (SQIsign) */
        if (pqh_test_quick() && (quick_done || eo->pq == PQH_COMP_SQISIGN_P500_27)) {
            printf("%s: skipped (quick mode)\n", name);
        } else {
            test_oqsprovider(s, eo);
            quick_done = 1;
            printf("%s: ok\n", name);
        }
        PQH_SIG_free(s);
        return;
    }
    if (e == NULL) {
        fprintf(stderr, "%s: not in the expected-properties table\n", name);
        pqh_test_failures++;
        PQH_SIG_free(s);
        return;
    }
    if (s == NULL) {
        return;
    }
    if (quick_skip(e, &e_same)) {
        printf("%s: skipped (quick mode: same configuration as %s)\n", name, e_same->name);
        PQH_SIG_free(s);
        return;
    }
    CHECK(strcmp(s->construction, "rfc10073") == 0 && s->standard == 1);
    CHECK(s->length_public_key == e->pk_len);
    CHECK(s->length_secret_key == e->sk_len);
    CHECK(s->length_signature == e->sig_len);
    CHECK(s->length_ctx_str_max == 255);
    CHECK(s->length_public_key <= PQH_SIG_MAX_LENGTH_PUBLIC_KEY);
    CHECK(s->length_secret_key <= PQH_SIG_MAX_LENGTH_SECRET_KEY);
    CHECK(s->length_signature <= PQH_SIG_MAX_LENGTH_SIGNATURE);

    CHECK_EQ_INT(PQH_SIG_keypair(s, pk, sk), PQH_SUCCESS);
    {
        static const size_t clens[] = {0, 16, 255};
        for (size_t i = 0; i < sizeof(clens) / sizeof(clens[0]); i++) {
            CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, clens[i], sk), PQH_SUCCESS);
            CHECK(len > 0 && len <= e->sig_len);
            CHECK_EQ_INT(PQH_SIG_verify(s, msg, MLEN, sig, len, ctx, clens[i], pk), PQH_SUCCESS);
            check_structure(e, sig, len, ctx, clens[i]);
        }
    }
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, ctx, 256, sk), PQH_ERR_INVALID_ARG);

    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig2, &len2, msg, MLEN, NULL, 0, sk), PQH_SUCCESS);
    CHECK(len != len2 || memcmp(sig, sig2, len) != 0); /* randomised */
    check_rejections(s, e, len);
    check_description(e);

    /* ECDSA: an ECPrivateKey whose framing differs (first and last byte) is rejected */
    if (pqh_sig_comp_meta(e->classical)->family == PQH_FAMILY_ECDSA) {
        for (size_t at = 32; at < e->sk_len; at += e->sk_len - 33) {
            sk[at] ^= 0x01;
            CHECK_EQ_INT(PQH_SIG_sign(s, sig, &len, msg, MLEN, NULL, 0, sk), PQH_ERROR);
            sk[at] ^= 0x01;
        }
    }

    /* fresh keys */
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk2, sk2), PQH_SUCCESS);
    CHECK(memcmp(pk, pk2, e->pk_len) != 0 && memcmp(sk, sk2, e->sk_len) != 0);

    printf("%s: ok\n", name);
    PQH_SIG_free(s);
}

/* Runs the checks on every enabled signature algorithm; skipped (77) when none is built. */
int main(void) {
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    if (PQH_SIG_alg_count() == 0) {
        printf("no signature algorithm in this build: skipped\n");
        PQH_destroy();
        return 77;
    }
    check_representative_examples();
    for (size_t i = 0; i < PQH_SIG_alg_count(); i++) {
        test_alg(PQH_SIG_alg_identifier(i));
    }
    PQH_destroy();
    return TEST_RESULT();
}
