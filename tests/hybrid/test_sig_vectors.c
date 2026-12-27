/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a hybrid signature known-answer file (.rsp) against the algorithm it names, through the
 * public API (docs/DESIGN.md, section 15.2). The file is the specification's (scripts/vectors/
 * hybrid_sig.py, scripts/vectors/oqsprovider.c) or, where the specification publishes none,
 * pqhybrid's (scripts/update_kats.py). Signing is randomised, so for each record (pk, sk, msg,
 * ctx, sig):
 *
 *   - the sizes of pk and sk are the algorithm's, and the signature fits length_signature;
 *   - the signature verifies over msg with ctx, and fails with another context (for an
 *     algorithm that takes contexts) and over another message;
 *   - a fresh signature with sk verifies with pk;
 *   - for RFC 10073, pk is the one sk gives: the ML-DSA key pair of the seed, and the traditional
 *     public key of tradSK (decoded from its ECPrivateKey for ECDSA), through the component
 *     layer (tests/hybrid/test_oqsprovider.c does the same for the oqsprovider construction).
 *
 * Usage:
 *   test_sig_vectors <file.rsp>     checks a file; an algorithm not in this build is skipped
 *                                   (exit 77)
 *   test_sig_vectors --write <out>  writes one record for every enabled algorithm, preceded by
 *                                   its file ("file = sig/<construction>/<name>.rsp"), for
 *                                   scripts/update_kats.py; each signature verifies before it is
 *                                   written */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "common/component_sig/component_sig.h"
#include "common/components/ec_scalar.h"

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"

/* Longest value of any algorithm (QR-UOV's and UOV's public keys reach tens and hundreds of KB). */
#define MAX_LEN                                                                                    \
    (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_SIG_MAX_LENGTH_SIGNATURE                                  \
         ? (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_SIG_MAX_LENGTH_SECRET_KEY                          \
                ? PQH_SIG_MAX_LENGTH_PUBLIC_KEY                                                    \
                : PQH_SIG_MAX_LENGTH_SECRET_KEY)                                                   \
         : (PQH_SIG_MAX_LENGTH_SIGNATURE > PQH_SIG_MAX_LENGTH_SECRET_KEY                           \
                ? PQH_SIG_MAX_LENGTH_SIGNATURE                                                     \
                : PQH_SIG_MAX_LENGTH_SECRET_KEY))

static uint8_t pk[MAX_LEN], sk[MAX_LEN], msg[MAX_LEN], ctx[MAX_LEN], sig[MAX_LEN], sig2[MAX_LEN],
    pk2[MAX_LEN], sk2[MAX_LEN];

/* Components of each RFC 10073 algorithm, to rebuild pk from sk. */
static const struct {
    const char *name;
    PQH_SIG_COMP_ID pq, classical;
} algorithms[] = {
    {"MLDSA44-Ed25519-SHA512", PQH_COMP_ML_DSA_44, PQH_COMP_ED25519},
    {"MLDSA44-ECDSA-P256-SHA256", PQH_COMP_ML_DSA_44, PQH_COMP_ECDSA_P256_SHA256},
    {"MLDSA65-ECDSA-P256-SHA512", PQH_COMP_ML_DSA_65, PQH_COMP_ECDSA_P256_SHA256},
    {"MLDSA65-ECDSA-P384-SHA512", PQH_COMP_ML_DSA_65, PQH_COMP_ECDSA_P384_SHA384},
    {"MLDSA65-Ed25519-SHA512", PQH_COMP_ML_DSA_65, PQH_COMP_ED25519},
    {"MLDSA87-ECDSA-P384-SHA512", PQH_COMP_ML_DSA_87, PQH_COMP_ECDSA_P384_SHA384},
};

/**
 * Decodes a hex field of a record.
 *
 * @param r the record
 * @param key field name
 * @param[out] out decoded bytes, at most MAX_LEN
 * @return The decoded length (0 for an empty field); 0 and a failure if the field is missing or
 *         not hex.
 */
static size_t field(const PQH_RSP *r, const char *key, uint8_t *out) {
    const char *v = pqh_rsp_get(r, key);
    size_t n = v != NULL ? pqh_test_unhex(out, MAX_LEN, v) : (size_t)-1;

    if (n == (size_t)-1) {
        fprintf(stderr, "tcId %s: bad or missing field '%s'\n", pqh_rsp_get(r, "tcId"), key);
        pqh_test_failures++;
        return 0;
    }
    return n;
}

/**
 * Checks that pk is the public key sk gives (RFC 10073, section 4.2).
 *
 * @param name the algorithm
 * @param tc the vector's tcId, for messages
 */
static void check_pk_from_sk(const char *name, const char *tc) {
    const PQH_SIG_COMP_META *pm, *pt;
    PQH_EC_CURVE curve = PQH_EC_P256;
    uint8_t d[48];
    size_t i;

    for (i = 0; i < sizeof(algorithms) / sizeof(algorithms[0]); i++) {
        if (strcmp(algorithms[i].name, name) == 0) {
            break;
        }
    }
    if (i == sizeof(algorithms) / sizeof(algorithms[0])) {
        fprintf(stderr, "%s: no component table entry\n", name);
        pqh_test_failures++;
        return;
    }
    pm = pqh_sig_comp_meta(algorithms[i].pq);
    pt = pqh_sig_comp_meta(algorithms[i].classical);
    if (pqh_comp_sig_keypair_from_seed(algorithms[i].pq, pk2, sk2, sk) != PQH_SUCCESS ||
        memcmp(pk2, pk, pm->pk_len) != 0) {
        fprintf(stderr, "tcId %s: the seed does not give mldsaPK\n", tc);
        pqh_test_failures++;
    }
    if (algorithms[i].classical == PQH_COMP_ED25519) {
        memcpy(d, sk + 32, pt->sk_len);
    } else {
        curve = algorithms[i].classical == PQH_COMP_ECDSA_P256_SHA256 ? PQH_EC_P256 : PQH_EC_P384;
        if (pqh_ec_private_key_decode(curve, d, sk + 32) != PQH_SUCCESS) {
            fprintf(stderr, "tcId %s: tradSK is not the expected ECPrivateKey\n", tc);
            pqh_test_failures++;
            return;
        }
    }
    if (pqh_comp_sig_pk_from_sk(algorithms[i].classical, pk2, d) != PQH_SUCCESS ||
        memcmp(pk2, pk + pm->pk_len, pt->pk_len) != 0) {
        fprintf(stderr, "tcId %s: tradSK does not give tradPK\n", tc);
        pqh_test_failures++;
    }
}

/**
 * Runs one vector.
 *
 * @param s the algorithm
 * @param r the record
 */
static void run(const PQH_SIG *s, const PQH_RSP *r) {
    const char *tc = pqh_rsp_get(r, "tcId");
    size_t pk_len = field(r, "pk", pk), sk_len = field(r, "sk", sk), mlen = field(r, "msg", msg),
           ctxlen = field(r, "ctx", ctx), sig_len = field(r, "sig", sig), sig2_len = 0;
    static const uint8_t other[] = "another context";

    if (pk_len != s->length_public_key || sk_len != s->length_secret_key || sig_len == 0 ||
        sig_len > s->length_signature) {
        fprintf(stderr, "tcId %s: sizes %zu/%zu/%zu, expected %zu/%zu/at most %zu\n", tc, pk_len,
                sk_len, sig_len, s->length_public_key, s->length_secret_key, s->length_signature);
        pqh_test_failures++;
        return;
    }
    if (PQH_SIG_verify(s, msg, mlen, sig, sig_len, ctx, ctxlen, pk) != PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: the signature does not verify\n", tc);
        pqh_test_failures++;
    }
    if (s->length_ctx_str_max > 0 && PQH_SIG_verify(s, msg, mlen, sig, sig_len, other,
                                                    sizeof(other) - 1, pk) != PQH_ERR_VERIFY) {
        fprintf(stderr, "tcId %s: the signature verifies with another context\n", tc);
        pqh_test_failures++;
    }
    if (PQH_SIG_verify(s, other, sizeof(other) - 1, sig, sig_len, ctx, ctxlen, pk) !=
        PQH_ERR_VERIFY) {
        fprintf(stderr, "tcId %s: the signature verifies over another message\n", tc);
        pqh_test_failures++;
    }
    if (PQH_SIG_sign(s, sig2, &sig2_len, msg, mlen, ctx, ctxlen, sk) != PQH_SUCCESS ||
        PQH_SIG_verify(s, msg, mlen, sig2, sig2_len, ctx, ctxlen, pk) != PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: a fresh signature with sk does not verify with pk\n", tc);
        pqh_test_failures++;
    }
    if (strcmp(s->construction, "rfc10073") == 0) {
        check_pk_from_sk(s->method_name, tc);
    }
}

/**
 * Writes one hex line.
 *
 * @param f the file
 * @param key the field name
 * @param p the bytes
 * @param len their length
 */
static void hex_line(FILE *f, const char *key, const uint8_t *p, size_t len) {
    size_t i;

    fprintf(f, "%s = ", key);
    for (i = 0; i < len; i++) {
        fprintf(f, "%02x", p[i]);
    }
    fputc('\n', f);
}

/**
 * The file name of an algorithm's known answers: its name in lower case, '-' as '_'.
 *
 * @param[out] out the name, with ".rsp"
 * @param cap its capacity
 * @param name the algorithm
 */
static void file_name(char *out, size_t cap, const char *name) {
    size_t i;

    for (i = 0; name[i] != '\0' && i + 5 < cap; i++) {
        char c = name[i];
        out[i] = c == '-' ? '_' : (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    snprintf(out + i, cap - i, ".rsp");
}

/**
 * Writes one record for every enabled algorithm: a key pair and a signature of a fixed message,
 * with a 16-byte context if the algorithm takes contexts, with the library's normal randomness.
 * A record is written only if its signature verifies.
 *
 * @param path the output file
 * @return 0 if every enabled algorithm was written, 1 otherwise.
 */
static int write_all(const char *path) {
    static const uint8_t kat_msg[] = "pqhybrid known-answer message";
    static const uint8_t kat_ctx[16] = "pqhybrid context";
    FILE *f = fopen(path, "w");
    char file[160];
    size_t i, sig_len, ctx_len;
    int failed = 0;

    if (f == NULL) {
        fprintf(stderr, "%s: cannot write\n", path);
        return 1;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (i = 0; i < PQH_SIG_alg_count(); i++) {
        const char *name = PQH_SIG_alg_identifier(i);
        PQH_SIG *s;

        if (!PQH_SIG_alg_is_enabled(name) || (s = PQH_SIG_new(name)) == NULL) {
            continue;
        }
        ctx_len = s->length_ctx_str_max >= sizeof(kat_ctx) ? sizeof(kat_ctx) : 0;
        sig_len = 0;
        if (PQH_SIG_keypair(s, pk, sk) != PQH_SUCCESS ||
            PQH_SIG_sign(s, sig, &sig_len, kat_msg, sizeof(kat_msg) - 1, kat_ctx, ctx_len, sk) !=
                PQH_SUCCESS ||
            PQH_SIG_verify(s, kat_msg, sizeof(kat_msg) - 1, sig, sig_len, kat_ctx, ctx_len, pk) !=
                PQH_SUCCESS) {
            fprintf(stderr, "%s: the generated signature does not verify\n", name);
            failed = 1;
        } else {
            file_name(file, sizeof(file), name);
            fprintf(f, "file = sig/%s/%s\nalgorithm = %s\ntcId = pqhybrid-0\n", s->construction,
                    file, name);
            hex_line(f, "pk", pk, s->length_public_key);
            hex_line(f, "sk", sk, s->length_secret_key);
            hex_line(f, "msg", kat_msg, sizeof(kat_msg) - 1);
            hex_line(f, "ctx", kat_ctx, ctx_len);
            hex_line(f, "sig", sig, sig_len);
            fputc('\n', f);
        }
        PQH_SIG_free(s);
    }
    PQH_destroy();
    return fclose(f) == 0 && !failed ? 0 : 1;
}

int main(int argc, char **argv) {
    PQH_RSP r;
    const char *name;
    PQH_SIG *s;
    int n, cases = 0;

    if (argc == 3 && strcmp(argv[1], "--write") == 0) {
        return write_all(argv[2]);
    }
    if (argc != 2 || !pqh_rsp_open(&r, argv[1])) {
        fprintf(stderr, "usage: test_sig_vectors <file.rsp> | --write <out>\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (name = pqh_rsp_get(&r, "algorithm")) == NULL) {
        fprintf(stderr, "%s: missing algorithm record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    if (!PQH_SIG_alg_is_enabled(name)) {
        printf("%s not in this build: skipped\n", name);
        pqh_rsp_close(&r);
        PQH_destroy();
        return 77;
    }
    s = PQH_SIG_new(name);
    CHECK(s != NULL);
    while (s != NULL && (n = pqh_rsp_next(&r)) > 0) {
        run(s, &r);
        cases++;
    }
    CHECK(cases > 0);
    printf("%s: %d vectors\n", name, cases);
    PQH_SIG_free(s);
    pqh_rsp_close(&r);
    PQH_destroy();
    return TEST_RESULT();
}
