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
 *     size.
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

#define MAX 8192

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

static uint8_t pk[MAX], sk[MAX], sig[MAX], sig2[MAX], pk2[MAX], sk2[MAX], ctx[256], mp[512];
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

/**
 * Runs every check on one algorithm.
 *
 * @param name algorithm name
 */
static void test_alg(const char *name) {
    const EXPECTED *e = find(name);
    PQH_SIG *s = PQH_SIG_new(name);
    size_t len = 0, len2 = 0;

    CHECK(s != NULL);
    if (e == NULL) {
        fprintf(stderr, "%s: not in the expected-properties table\n", name);
        pqh_test_failures++;
        PQH_SIG_free(s);
        return;
    }
    if (s == NULL) {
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

    for (size_t i = 0; i < sizeof(ctx); i++) {
        ctx[i] = (uint8_t)i;
    }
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
