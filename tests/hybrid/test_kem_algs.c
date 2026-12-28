/* SPDX-License-Identifier: Apache-2.0 */

/* Every enabled KEM algorithm through the public API (docs/DESIGN.md, section 15.2), checked
 * against an expected-properties table written from the specifications, independently of the
 * construction code:
 *
 *   - sizes: public key (client key share), ciphertext (server key share), shared secret and
 *     secret key, as the specs' tables give them;
 *   - round trip, and fresh keys and shared secrets on each call;
 *   - wire order of the concatenation constructions: each component's part of the public key,
 *     secret key, ciphertext and shared secret is where the spec puts it, checked by running the
 *     component on the slices;
 *   - tampering with each component's part of the ciphertext changes only that component's part
 *     of a concatenated secret (or the whole combined secret), or fails;
 *   - an ML-KEM encapsulation key failing the FIPS 203 modulus check is rejected;
 *   - LAMPS composite KEM with ECDH: a private key whose ECPrivateKey framing differs is
 *     rejected;
 *   - oqsprovider: the keys' length fields are in the descriptions (the rest of its framing is
 *     tested in tests/hybrid/test_oqsprovider.c, the sizes come from oqs-provider's vectors);
 *   - the construction's description of each value (kem_layout.h, drawn in the construction
 *     documents) agrees with the table: the per-component parts are the table's components, in
 *     its wire order, with the components' lengths, and every value's parts add up to its size.
 *
 * An enabled algorithm missing from the table fails the test, so that the table follows
 * algorithms.yml. With PQH_TEST_QUICK set (Valgrind), only the first algorithm of each
 * configuration runs (tests/common/quick.h; for the CFRG hybrid KEMs the key format and the
 * combiner are part of it). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/quick.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "kem/kem_layout.h"

#define MAX 65536

/* Expected properties of one algorithm. */
typedef struct {
    const char *name;
    size_t pk_len, sk_len, ct_len, ss_len;
    int concat;              /* 1: shared secret = component secrets concatenated */
    size_t n;                /* number of components */
    PQH_KEM_COMP_ID comp[3]; /* components in wire order */
    int sk_pqhybrid;         /* 1: secret key pqhybrid-defined (besides the concatenations') */
    int c2pri;               /* CFRG hybrid KEMs: 1 for the C2PRI combiner (CG), 0 for UG */
} EXPECTED;

/* Sizes from draft-ietf-lamps-pq-composite-kem-24 (section 7 and appendix A: secret key = 64-byte
 * ML-KEM seed || traditional key, an ECPrivateKey of 51 / 64 bytes for P-256 / P-384) and
 * draft-connolly-cfrg-xwing-kem-11 (section 5). */
static const EXPECTED expected_combined[] = {
    {"MLKEM768-ECDH-P256-SHA3-256",
     1249,
     115,
     1153,
     32,
     0,
     2,
     {PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256},
     0,
     0},
    {"MLKEM1024-ECDH-P384-SHA3-256",
     1665,
     128,
     1665,
     32,
     0,
     2,
     {PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384},
     0,
     0},
    {"MLKEM768-X25519-SHA3-256",
     1216,
     96,
     1120,
     32,
     0,
     2,
     {PQH_COMP_ML_KEM_768, PQH_COMP_X25519},
     0,
     0},
    {"MLKEM768-ECDH-P384-SHA3-256",
     1281,
     128,
     1185,
     32,
     0,
     2,
     {PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P384},
     0,
     0},
    {"MLKEM1024-X448-SHA3-256",
     1624,
     120,
     1624,
     32,
     0,
     2,
     {PQH_COMP_ML_KEM_1024, PQH_COMP_X448},
     0,
     0},
    {"X-Wing", 1216, 32, 1120, 32, 0, 2, {PQH_COMP_ML_KEM_768, PQH_COMP_X25519}, 0, 0},
};

/* Sizes from RFC 10024 (section 4), draft-preussmattsson-tls-mlkem1024-x448-04 (section 3) and
 * draft-preussmattsson-tls-hqckem-03 (section 3). Secret keys are pqhybrid-defined: the
 * components' secret keys, ML-KEM expanded (FIPS 203: 2400 / 3168 bytes). */
static const EXPECTED expected[] = {
    {"X25519MLKEM768", 1216, 2432, 1120, 64, 1, 2, {PQH_COMP_ML_KEM_768, PQH_COMP_X25519}, 0, 0},
    {"SecP256r1MLKEM768",
     1249,
     2432,
     1153,
     64,
     1,
     2,
     {PQH_COMP_ECDH_P256, PQH_COMP_ML_KEM_768},
     0,
     0},
    {"SecP384r1MLKEM1024",
     1665,
     3216,
     1665,
     80,
     1,
     2,
     {PQH_COMP_ECDH_P384, PQH_COMP_ML_KEM_1024},
     0,
     0},
    {"MLKEM1024X448", 1624, 3224, 1624, 88, 1, 2, {PQH_COMP_ML_KEM_1024, PQH_COMP_X448}, 0, 0},
    {"MLKEM768X448", 1240, 2456, 1144, 88, 1, 2, {PQH_COMP_ML_KEM_768, PQH_COMP_X448}, 0, 0},
    {"HQCKEM192X25519", 4546, 64, 9010, 64, 1, 2, {PQH_COMP_HQC_3, PQH_COMP_X25519}, 0, 0},
    {"HQCKEM256X448", 7293, 88, 14477, 88, 1, 2, {PQH_COMP_HQC_5, PQH_COMP_X448}, 0, 0},
    {"HQCKEM192MLKEM768", 5698, 2432, 10066, 64, 1, 2, {PQH_COMP_HQC_3, PQH_COMP_ML_KEM_768}, 0, 0},
    {"HQCKEM256MLKEM1024",
     8805,
     3200,
     15989,
     64,
     1,
     2,
     {PQH_COMP_HQC_5, PQH_COMP_ML_KEM_1024},
     0,
     0},
    {"HQCKEM192MLKEM768X25519",
     5730,
     2464,
     10098,
     96,
     1,
     3,
     {PQH_COMP_HQC_3, PQH_COMP_ML_KEM_768, PQH_COMP_X25519},
     0,
     0},
    {"HQCKEM256MLKEM1024X448",
     8861,
     3256,
     16045,
     120,
     1,
     3,
     {PQH_COMP_HQC_5, PQH_COMP_ML_KEM_1024, PQH_COMP_X448},
     0,
     0},
};

/* Sizes from draft-irtf-cfrg-hybrid-kems-12, section 5: ek and ct are the components' values
 * concatenated, PQ first; the shared secret is 32 bytes (KDF output, min of the components'); the
 * seed decapsulation key is max(KEM_PQ.Nseed = 64, Group_T.Nseed = 32) = 64 bytes; the
 * alternative decapsulation key (section 5.2, used for HQC) is dk_PQ || ek_PQ || dk_T || ek_T,
 * pqhybrid-defined. Component sizes: FIPS 203, HQC as in liboqs 0.17.0, RFC 7748, SEC 1.
 * expanded: 1 for that alternative key format; c2pri: 1 for the C2PRI combiner (CG). */
#define CFRG(name, pk_len, sk_len, ct_len, pq, t, expanded, c2pri)                                 \
    { name, pk_len, sk_len, ct_len, 32, 0, 2, {pq, t}, expanded, c2pri }
static const EXPECTED expected_cfrg[] = {
    CFRG("MLKEM768-X25519-UG", 1216, 64, 1120, PQH_COMP_ML_KEM_768, PQH_COMP_X25519, 0, 0),
    CFRG("MLKEM768-P256-UG", 1249, 64, 1153, PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256, 0, 0),
    CFRG("HQC3-X25519-UG", 4546, 4610, 9010, PQH_COMP_HQC_3, PQH_COMP_X25519, 1, 0),
    CFRG("HQC3-P256-UG", 4579, 4643, 9043, PQH_COMP_HQC_3, PQH_COMP_ECDH_P256, 1, 0),
    CFRG("MLKEM1024-X448-UG", 1624, 64, 1624, PQH_COMP_ML_KEM_1024, PQH_COMP_X448, 0, 0),
    CFRG("MLKEM1024-P384-UG", 1665, 64, 1665, PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384, 0, 0),
    CFRG("HQC5-X448-UG", 7293, 7381, 14477, PQH_COMP_HQC_5, PQH_COMP_X448, 1, 0),
    CFRG("HQC5-P384-UG", 7334, 7414, 14518, PQH_COMP_HQC_5, PQH_COMP_ECDH_P384, 1, 0),
    CFRG("MLKEM768-X25519-CG", 1216, 64, 1120, PQH_COMP_ML_KEM_768, PQH_COMP_X25519, 0, 1),
    CFRG("MLKEM768-P256-CG", 1249, 64, 1153, PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256, 0, 1),
    CFRG("HQC3-X25519-CG", 4546, 4610, 9010, PQH_COMP_HQC_3, PQH_COMP_X25519, 1, 1),
    CFRG("HQC3-P256-CG", 4579, 4643, 9043, PQH_COMP_HQC_3, PQH_COMP_ECDH_P256, 1, 1),
    CFRG("MLKEM1024-X448-CG", 1624, 64, 1624, PQH_COMP_ML_KEM_1024, PQH_COMP_X448, 0, 1),
    CFRG("MLKEM1024-P384-CG", 1665, 64, 1665, PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384, 0, 1),
    CFRG("HQC5-X448-CG", 7293, 7381, 14477, PQH_COMP_HQC_5, PQH_COMP_X448, 1, 1),
    CFRG("HQC5-P384-CG", 7334, 7414, 14518, PQH_COMP_HQC_5, PQH_COMP_ECDH_P384, 1, 1),
};

/* Sizes of the pqhybrid-defined RFC 9954 combinations: every value is the components' values
 * concatenated in wire order (the EC group first, unless it is not FIPS-approved and the PQ KEM
 * is; without an EC group, ML-KEM first), the secret key pqhybrid-defined as for the TLS
 * groups. Component sizes: FIPS 203; NTRU-HPS and FrodoKEM as in
 * their NIST submissions (liboqs 0.17.0); RFC 7748; SEC 1. */
#define RFC9954(name, pk_len, sk_len, ct_len, ss_len, n, ...)                                      \
    { name, pk_len, sk_len, ct_len, ss_len, 1, n, __VA_ARGS__, 0, 0 }
static const EXPECTED expected_rfc9954[] = {
    RFC9954("X25519NTRUHPS2048677", 962, 1266, 962, 64, 2,
            {PQH_COMP_X25519, PQH_COMP_NTRU_HPS2048677}),
    RFC9954("SecP256r1NTRUHPS2048677", 995, 1266, 995, 64, 2,
            {PQH_COMP_ECDH_P256, PQH_COMP_NTRU_HPS2048677}),
    RFC9954("X25519FrodoKEM976AES", 15664, 31328, 15824, 56, 2,
            {PQH_COMP_X25519, PQH_COMP_FRODOKEM_976_AES}),
    RFC9954("SecP256r1FrodoKEM976AES", 15697, 31328, 15857, 56, 2,
            {PQH_COMP_ECDH_P256, PQH_COMP_FRODOKEM_976_AES}),
    RFC9954("X448NTRUHPS4096821", 1286, 1646, 1286, 88, 2,
            {PQH_COMP_X448, PQH_COMP_NTRU_HPS4096821}),
    RFC9954("SecP384r1NTRUHPS4096821", 1327, 1638, 1327, 80, 2,
            {PQH_COMP_ECDH_P384, PQH_COMP_NTRU_HPS4096821}),
    RFC9954("X448FrodoKEM1344AES", 21576, 43144, 21752, 88, 2,
            {PQH_COMP_X448, PQH_COMP_FRODOKEM_1344_AES}),
    RFC9954("SecP384r1FrodoKEM1344AES", 21617, 43136, 21793, 80, 2,
            {PQH_COMP_ECDH_P384, PQH_COMP_FRODOKEM_1344_AES}),
    RFC9954("MLKEM768NTRUHPS2048677", 2114, 3634, 2018, 64, 2,
            {PQH_COMP_ML_KEM_768, PQH_COMP_NTRU_HPS2048677}),
    RFC9954("MLKEM768FrodoKEM976AES", 16816, 33696, 16880, 56, 2,
            {PQH_COMP_ML_KEM_768, PQH_COMP_FRODOKEM_976_AES}),
    RFC9954("MLKEM1024NTRUHPS4096821", 2798, 4758, 2798, 64, 2,
            {PQH_COMP_ML_KEM_1024, PQH_COMP_NTRU_HPS4096821}),
    RFC9954("MLKEM1024FrodoKEM1344AES", 23088, 46256, 23264, 64, 2,
            {PQH_COMP_ML_KEM_1024, PQH_COMP_FRODOKEM_1344_AES}),
    RFC9954("SecP256r1MLKEM768NTRUHPS2048677", 2179, 3666, 2083, 96, 3,
            {PQH_COMP_ECDH_P256, PQH_COMP_ML_KEM_768, PQH_COMP_NTRU_HPS2048677}),
    RFC9954("SecP256r1MLKEM768FrodoKEM976AES", 16881, 33728, 16945, 88, 3,
            {PQH_COMP_ECDH_P256, PQH_COMP_ML_KEM_768, PQH_COMP_FRODOKEM_976_AES}),
    RFC9954("SecP384r1MLKEM1024NTRUHPS4096821", 2895, 4806, 2895, 112, 3,
            {PQH_COMP_ECDH_P384, PQH_COMP_ML_KEM_1024, PQH_COMP_NTRU_HPS4096821}),
    RFC9954("SecP384r1MLKEM1024FrodoKEM1344AES", 23185, 46304, 23361, 112, 3,
            {PQH_COMP_ECDH_P384, PQH_COMP_ML_KEM_1024, PQH_COMP_FRODOKEM_1344_AES}),
};

/* Sizes oqs-provider gives (tests/vectors/kem/oqsprovider/, written by oqs-provider at commit
 * 9850e3e): pk = 4 + classical pk + PQ pk; sk = 4 + classical sk (ECPrivateKey with the public
 * key: 121 / 167 bytes for P-256 / P-384; X25519 / X448 raw) + PQ sk; ct and ss concatenated,
 * classical first except for x25519_mlkem512 and x448_mlkem768. */
#define OQSPROVIDER(name, pk_len, sk_len, ct_len, ss_len, ...)                                     \
    { name, pk_len, sk_len, ct_len, ss_len, 1, 2, __VA_ARGS__, 0, 0 }
static const EXPECTED expected_oqsprovider[] = {
    OQSPROVIDER("x25519_mlkem512", 836, 1668, 800, 64, {PQH_COMP_ML_KEM_512, PQH_COMP_X25519}),
    OQSPROVIDER("p384_mlkem768", 1285, 2571, 1185, 80, {PQH_COMP_ECDH_P384, PQH_COMP_ML_KEM_768}),
    OQSPROVIDER("x448_mlkem768", 1244, 2460, 1144, 88, {PQH_COMP_ML_KEM_768, PQH_COMP_X448}),
    OQSPROVIDER("p256_hqc1", 2310, 157, 4498, 64, {PQH_COMP_ECDH_P256, PQH_COMP_HQC_1}),
    OQSPROVIDER("x25519_hqc1", 2277, 68, 4465, 64, {PQH_COMP_X25519, PQH_COMP_HQC_1}),
    OQSPROVIDER("p384_hqc3", 4615, 203, 9075, 80, {PQH_COMP_ECDH_P384, PQH_COMP_HQC_3}),
    OQSPROVIDER("x448_hqc3", 4574, 92, 9034, 88, {PQH_COMP_X448, PQH_COMP_HQC_3}),
    OQSPROVIDER("p384_frodo976aes", 15733, 31467, 15889, 72,
                {PQH_COMP_ECDH_P384, PQH_COMP_FRODOKEM_976_AES}),
    OQSPROVIDER("x448_frodo976aes", 15692, 31356, 15848, 80,
                {PQH_COMP_X448, PQH_COMP_FRODOKEM_976_AES}),
};

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[256], ss2[256], pk2[MAX], sk2[MAX], part[256];

/**
 * Whether an algorithm is framed as oqs-provider frames it: pk and sk start with a 4-byte length
 * field, the classical ECDH secret key is an ECPrivateKey, and the secret key is oqs-provider's,
 * not pqhybrid-defined.
 *
 * @param e the expected properties
 * @return 1 for an entry of expected_oqsprovider, 0 otherwise.
 */
static int framed(const EXPECTED *e) {
    const size_t n = sizeof(expected_oqsprovider) / sizeof(expected_oqsprovider[0]);

    return e >= expected_oqsprovider && e < expected_oqsprovider + n;
}

/**
 * Finds the expected properties of an algorithm.
 *
 * @param name algorithm name
 * @return The table entry, or NULL.
 */
static const EXPECTED *find(const char *name) {
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        if (strcmp(expected[i].name, name) == 0) {
            return &expected[i];
        }
    }
    for (size_t i = 0; i < sizeof(expected_cfrg) / sizeof(expected_cfrg[0]); i++) {
        if (strcmp(expected_cfrg[i].name, name) == 0) {
            return &expected_cfrg[i];
        }
    }
    for (size_t i = 0; i < sizeof(expected_rfc9954) / sizeof(expected_rfc9954[0]); i++) {
        if (strcmp(expected_rfc9954[i].name, name) == 0) {
            return &expected_rfc9954[i];
        }
    }
    for (size_t i = 0; i < sizeof(expected_oqsprovider) / sizeof(expected_oqsprovider[0]); i++) {
        if (strcmp(expected_oqsprovider[i].name, name) == 0) {
            return &expected_oqsprovider[i];
        }
    }
    for (size_t i = 0; i < sizeof(expected_combined) / sizeof(expected_combined[0]); i++) {
        if (strcmp(expected_combined[i].name, name) == 0) {
            return &expected_combined[i];
        }
    }
    return NULL;
}

/**
 * Checks the wire order of a concatenation algorithm: each component, run on its slices of the
 * secret key and the ciphertext, gives its slice of the shared secret.
 *
 * @param e the expected properties
 */
static void check_wire_order(const EXPECTED *e) {
    size_t o_sk = 0, o_ct = 0, o_ss = 0;

    for (size_t i = 0; i < e->n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(e->comp[i]);

        CHECK_EQ_INT(pqh_comp_kem_decaps(e->comp[i], part, ct + o_ct, sk + o_sk), PQH_SUCCESS);
        CHECK(memcmp(part, ss + o_ss, m->ss_len) == 0);
        o_sk += m->sk_len;
        o_ct += m->ct_len;
        o_ss += m->ss_len;
    }
    CHECK(o_sk == e->sk_len && o_ct == e->ct_len && o_ss == e->ss_len);
}

/**
 * Checks the construction's description of every value against the expected properties.
 *
 * @param name algorithm name
 * @param e the expected properties
 */
static void check_description(const char *name, const EXPECTED *e) {
    const size_t total[PQH_KEM_VALUE__COUNT] = {e->pk_len, e->ct_len, e->ss_len, e->sk_len};

    for (int v = 0; v < PQH_KEM_VALUE__COUNT; v++) {
        PQH_KEM_LAYOUT layout;
        size_t sum = 0, next = 0;

        CHECK_EQ_INT(pqh_kem_layout(name, (PQH_KEM_VALUE)v, &layout), PQH_SUCCESS);
        CHECK(layout.count >= 1);
        for (size_t i = 0; i < layout.count; i++) {
            const PQH_KEM_LAYOUT_PART *part_i = &layout.part[i];

            CHECK(part_i->content != NULL && part_i->length > 0);
            sum += part_i->length;
            if (part_i->component == PQH_KEM_LAYOUT_WHOLE) {
                if (framed(e) && i == 0 && (v == PQH_KEM_VALUE_PK || v == PQH_KEM_VALUE_SK)) {
                    CHECK(part_i->length == 4); /* the length field before the components */
                    continue;
                }
                CHECK(layout.count == 1); /* a whole-value part is the only one */
                continue;
            }
            /* the components of the parts, in the table's wire order */
            CHECK(next < e->n && part_i->component == e->comp[next]);
            next++;
        }
        CHECK(sum == total[v]);
        /* public key and ciphertext are always per component, with the components' sizes */
        if (v == PQH_KEM_VALUE_PK || v == PQH_KEM_VALUE_CT || e->concat) {
            const size_t first =
                framed(e) && (v == PQH_KEM_VALUE_PK || v == PQH_KEM_VALUE_SK) ? 1 : 0;

            CHECK(layout.count == e->n + first);
            for (size_t i = 0; i + first < layout.count && i < e->n; i++) {
                const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(e->comp[i]);
                const size_t len[PQH_KEM_VALUE__COUNT] = {m->pk_len, m->ct_len, m->ss_len,
                                                          m->sk_len};
                /* a framed classical secret key is longer than the component's */
                if ((v != PQH_KEM_VALUE_SK || e->concat) &&
                    !(framed(e) && v == PQH_KEM_VALUE_SK && m->role == PQH_ROLE_CLASSICAL &&
                      m->family == PQH_FAMILY_ECDH)) {
                    CHECK(layout.part[i + first].length == len[v]);
                }
            }
        }
        /* only secret keys can be pqhybrid-defined: the concatenations' and those marked; the
         * oqsprovider secret keys are oqs-provider's */
        CHECK(layout.pqhybrid_defined ==
              ((e->concat || e->sk_pqhybrid) && !framed(e) && v == PQH_KEM_VALUE_SK));
    }
    {
        PQH_KEM_LAYOUT layout;
        CHECK_EQ_INT(pqh_kem_layout("no such algorithm", PQH_KEM_VALUE_PK, &layout),
                     PQH_ERR_UNSUPPORTED);
        CHECK_EQ_INT(pqh_kem_layout(name, PQH_KEM_VALUE__COUNT, &layout), PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_kem_layout(name, PQH_KEM_VALUE_PK, NULL), PQH_ERR_INVALID_ARG);
    }
}

/**
 * Tampers with one byte of each component's part of the ciphertext: decapsulation fails (with a
 * cleansed secret) or gives another secret; for a concatenation, only that component's part.
 *
 * @param kem the algorithm
 * @param e the expected properties
 */
static void check_tamper(const PQH_KEM *kem, const EXPECTED *e) {
    size_t o_ct = 0, o_ss = 0;

    for (size_t i = 0; i < e->n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(e->comp[i]);
        size_t at = o_ct + m->ct_len - 1;
        PQH_STATUS ret;

        ct[at] ^= 0x01;
        ret = PQH_KEM_decaps(kem, ss2, ct, sk);
        if (ret == PQH_SUCCESS) {
            if (e->concat) {
                CHECK(memcmp(ss2 + o_ss, ss + o_ss, m->ss_len) != 0);
                CHECK(memcmp(ss2, ss, o_ss) == 0);
                CHECK(memcmp(ss2 + o_ss + m->ss_len, ss + o_ss + m->ss_len,
                             e->ss_len - o_ss - m->ss_len) == 0);
            } else {
                CHECK(memcmp(ss2, ss, e->ss_len) != 0);
            }
        } else {
            CHECK(pqh_all_zero(ss2, e->ss_len));
        }
        ct[at] ^= 0x01;
        o_ct += m->ct_len;
        o_ss += m->ss_len;
    }
}

/**
 * Corrupts the ML-KEM part of the public key (first coefficient set to 4095 >= q): encapsulation
 * must fail (FIPS 203 encapsulation key check; required by every spec here).
 *
 * @param kem the algorithm
 * @param e the expected properties
 */
static void check_mlkem_ek(const PQH_KEM *kem, const EXPECTED *e) {
    size_t o_pk = framed(e) ? 4 : 0;

    for (size_t i = 0; i < e->n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(e->comp[i]);

        if (m->family == PQH_FAMILY_MLKEM) {
            memcpy(pk2, pk, e->pk_len);
            pk2[o_pk] = 0xff;
            pk2[o_pk + 1] |= 0x0f;
            CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss2, pk2), PQH_ERROR);
            CHECK(pqh_all_zero(ss2, e->ss_len));
        }
        o_pk += m->pk_len;
    }
}

/**
 * Quick mode's choice of an algorithm (tests/common/quick.h): whether one already run has the
 * same configuration, that is the same construction, the same shared-secret and secret-key
 * forms, the same combiner choice, and components of the same kinds in order. Records the
 * algorithm as run when it is chosen.
 *
 * @param kem the algorithm's object, for its construction
 * @param e its expected properties
 * @param[out] same the name of the algorithm already run with the same configuration, or NULL
 * @return 1 to leave the algorithm out, 0 to run it (always 0 outside quick mode).
 */
static int quick_skip(const PQH_KEM *kem, const EXPECTED *e, const char **same) {
    static struct {
        const char *construction;
        const EXPECTED *e;
    } run[64];
    static size_t n_run = 0;

    *same = NULL;
    if (!pqh_test_quick()) {
        return 0;
    }
    for (size_t r = 0; r < n_run; r++) {
        const EXPECTED *o = run[r].e;
        if (strcmp(run[r].construction, kem->construction) == 0 && o->n == e->n &&
            o->concat == e->concat && o->sk_pqhybrid == e->sk_pqhybrid && o->c2pri == e->c2pri &&
            pqh_test_same_kem_kinds(o->comp, e->comp, e->n)) {
            *same = o->name;
            return 1;
        }
    }
    CHECK(n_run < sizeof(run) / sizeof(run[0]));
    if (n_run < sizeof(run) / sizeof(run[0])) {
        run[n_run].construction = kem->construction;
        run[n_run].e = e;
        n_run++;
    }
    return 0;
}

/**
 * Tests one algorithm.
 *
 * @param name algorithm name
 */
static void test_alg(const char *name) {
    const EXPECTED *e = find(name);
    const char *same = NULL;
    PQH_KEM *kem = PQH_KEM_new(name);

    CHECK(kem != NULL);
    if (e == NULL) {
        fprintf(stderr, "%s: not in the expected-properties table\n", name);
        pqh_test_failures++;
        PQH_KEM_free(kem);
        return;
    }
    if (kem == NULL) {
        return;
    }
    if (quick_skip(kem, e, &same)) {
        printf("%s: skipped (quick mode: same configuration as %s)\n", name, same);
        PQH_KEM_free(kem);
        return;
    }
    CHECK(kem->length_public_key == e->pk_len);
    CHECK(kem->length_secret_key == e->sk_len);
    CHECK(kem->length_ciphertext == e->ct_len);
    CHECK(kem->length_shared_secret == e->ss_len);
    CHECK(kem->raw_shared_secret == e->concat);
    CHECK(kem->length_public_key <= PQH_KEM_MAX_LENGTH_PUBLIC_KEY);
    CHECK(kem->length_secret_key <= PQH_KEM_MAX_LENGTH_SECRET_KEY);
    CHECK(kem->length_ciphertext <= PQH_KEM_MAX_LENGTH_CIPHERTEXT);
    CHECK(kem->length_shared_secret <= PQH_KEM_MAX_LENGTH_SHARED_SECRET);

    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, e->ss_len) == 0);
    if (e->concat && !framed(e)) { /* framed keys: tests/hybrid/test_oqsprovider.c */
        check_wire_order(e);
    }
    check_description(name, e);
    check_tamper(kem, e);
    check_mlkem_ek(kem, e);
    if (strcmp(kem->construction, "lamps_composite_kem") == 0 &&
        pqh_kem_comp_meta(e->comp[1])->family == PQH_FAMILY_ECDH) {
        for (size_t at = 64; at < e->sk_len; at += e->sk_len - 65) { /* first and last byte */
            sk[at] ^= 0x01;
            CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_ERROR);
            CHECK(pqh_all_zero(ss2, e->ss_len));
            sk[at] ^= 0x01;
        }
    }

    /* fresh keys and secrets */
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk2, sk2), PQH_SUCCESS);
    CHECK(memcmp(pk, pk2, e->pk_len) != 0 && memcmp(sk, sk2, e->sk_len) != 0);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss2, pk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, e->ss_len) != 0);

    printf("%s: ok\n", name);
    PQH_KEM_free(kem);
}

int main(void) {
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK(PQH_KEM_alg_count() > 0);
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        test_alg(PQH_KEM_alg_identifier(i));
    }
    PQH_destroy();
    return TEST_RESULT();
}
