/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a hybrid signature known-answer file (.rsp) against the algorithm it names, through the
 * public API (docs/DESIGN.md, section 15.2). The file is either imported from the algorithm's
 * specification (scripts/vectors/hybrid_sig.py) or built by pqhybrid (<name>-pqhybrid.rsp,
 * scripts/update_kats.py). Every record is checked the same way, as far as its fields allow:
 *
 *   - a record with randomness (keygen_rand, sign_rand): in deterministic mode
 *     (tests/common/test_rng.h), key generation run on keygen_rand gives pk and sk, and signing
 *     msg with ctx run on sign_rand gives sig; each operation takes exactly the recorded bytes;
 *   - every record: the sizes are the algorithm's and the signature fits length_signature; sig
 *     verifies over msg with ctx, and fails with another context (for an algorithm that takes
 *     contexts) and over another message; a fresh signature with sk verifies with pk; for RFC
 *     10073, pk is the one sk gives: the ML-DSA key pair of the seed, and the traditional public
 *     key of tradSK (decoded from its ECPrivateKey for ECDSA), through the component layer.
 *
 * Usage:
 *   test_sig_vectors <file.rsp>     checks a file; an algorithm not in this build is skipped
 *                                   (exit 77)
 *   test_sig_vectors --write <out>  writes one record with randomness for every enabled
 *                                   algorithm, each block preceded by its file
 *                                   ("file = sig/<construction>/<name>-pqhybrid.rsp"), for
 *                                   scripts/update_kats.py
 *
 * A written algorithm's randomness comes from the NIST DRBG seeded with
 * SHA-384("pqhybrid kat:" || algorithm); it signs a fixed message with a 16-byte context, or none
 * if the algorithm takes no context. Each written record is computed twice and must agree. */

#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>

#include <pqhybrid/pqhybrid.h>

#include "common/component_sig/component_sig.h"
#include "common/components/ec_scalar.h"

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "../common/test_rng.h"

/* Longest value of any algorithm (UOV's public keys reach hundreds of KB). */
#define MAX_LEN                                                                                    \
    (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_SIG_MAX_LENGTH_SIGNATURE                                  \
         ? (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_SIG_MAX_LENGTH_SECRET_KEY                          \
                ? PQH_SIG_MAX_LENGTH_PUBLIC_KEY                                                    \
                : PQH_SIG_MAX_LENGTH_SECRET_KEY)                                                   \
         : (PQH_SIG_MAX_LENGTH_SIGNATURE > PQH_SIG_MAX_LENGTH_SECRET_KEY                           \
                ? PQH_SIG_MAX_LENGTH_SIGNATURE                                                     \
                : PQH_SIG_MAX_LENGTH_SECRET_KEY))
/* Longest randomness of one operation, message and context. */
#define RAND_MAX_LEN 16384
#define MSG_MAX_LEN  1024

/* A record's values. */
typedef struct {
    uint8_t pk[MAX_LEN], sk[MAX_LEN], sig[PQH_SIG_MAX_LENGTH_SIGNATURE], msg[MSG_MAX_LEN], ctx[256];
    uint8_t keygen_rand[RAND_MAX_LEN], sign_rand[RAND_MAX_LEN];
    size_t pk_len, sk_len, sig_len, msg_len, ctx_len, keygen_rand_len, sign_rand_len;
    int has_rand;
} VALUES;

static VALUES rec, run1, run2;
static uint8_t pk2[MAX_LEN], sk2[MAX_LEN], sig2[PQH_SIG_MAX_LENGTH_SIGNATURE];
static const char *tc = "";
static const uint8_t kat_msg[] = "pqhybrid known-answer message";
static const uint8_t kat_ctx[16] = "pqhybrid context";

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
 * @param[out] out decoded bytes
 * @param max capacity of out
 * @param[out] len the decoded length (0 for an empty field)
 * @return 1 if present and valid; 0 (and a failure) if missing or not hex.
 */
static int field(const PQH_RSP *r, const char *key, uint8_t *out, size_t max, size_t *len) {
    const char *v = pqh_rsp_get(r, key);
    size_t n = v != NULL ? pqh_test_unhex(out, max, v) : (size_t)-1;

    if (n == (size_t)-1) {
        fprintf(stderr, "tcId %s: bad or missing field '%s'\n", tc, key);
        pqh_test_failures++;
        return 0;
    }
    *len = n;
    return 1;
}

/**
 * Compares a computed value with the record's; reports the first differing byte.
 *
 * @param what the value's name
 * @param a computed bytes
 * @param a_len their length
 * @param b the record's bytes
 * @param b_len their length
 * @return 1 if equal, 0 otherwise (reported).
 */
static int same(const char *what, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    size_t i = 0;

    if (a_len == b_len && memcmp(a, b, a_len) == 0) {
        return 1;
    }
    if (a_len != b_len) {
        fprintf(stderr, "tcId %s: %s is %zu bytes, the known answer %zu\n", tc, what, a_len, b_len);
    } else {
        while (a[i] == b[i]) {
            i++;
        }
        fprintf(stderr, "tcId %s: %s differs from the known answer at byte %zu\n", tc, what, i);
    }
    pqh_test_failures++;
    return 0;
}

/**
 * Checks that pk is the public key sk gives (RFC 10073, section 4.2).
 *
 * @param name the algorithm
 * @param v the record
 */
static void check_pk_from_sk(const char *name, const VALUES *v) {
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
    if (pqh_comp_sig_keypair_from_seed(algorithms[i].pq, pk2, sk2, v->sk) != PQH_SUCCESS ||
        memcmp(pk2, v->pk, pm->pk_len) != 0) {
        fprintf(stderr, "tcId %s: the seed does not give mldsaPK\n", tc);
        pqh_test_failures++;
    }
    if (algorithms[i].classical == PQH_COMP_ED25519) {
        memcpy(d, v->sk + 32, pt->sk_len);
    } else {
        curve = algorithms[i].classical == PQH_COMP_ECDSA_P256_SHA256 ? PQH_EC_P256 : PQH_EC_P384;
        if (pqh_ec_private_key_decode(curve, d, v->sk + 32) != PQH_SUCCESS) {
            fprintf(stderr, "tcId %s: tradSK is not the expected ECPrivateKey\n", tc);
            pqh_test_failures++;
            return;
        }
    }
    if (pqh_comp_sig_pk_from_sk(algorithms[i].classical, pk2, d) != PQH_SUCCESS ||
        memcmp(pk2, v->pk + pm->pk_len, pt->pk_len) != 0) {
        fprintf(stderr, "tcId %s: tradSK does not give tradPK\n", tc);
        pqh_test_failures++;
    }
}

/**
 * The checks every record gets (file comment).
 *
 * @param s the algorithm
 * @param v the record
 */
static void check_values(const PQH_SIG *s, const VALUES *v) {
    static const uint8_t other[] = "another context";
    size_t sig2_len = 0;

    if (PQH_SIG_verify(s, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk) !=
        PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: the signature does not verify\n", tc);
        pqh_test_failures++;
    }
    if (s->length_ctx_str_max > 0 &&
        PQH_SIG_verify(s, v->msg, v->msg_len, v->sig, v->sig_len, other, sizeof(other) - 1,
                       v->pk) != PQH_ERR_VERIFY) {
        fprintf(stderr, "tcId %s: the signature verifies with another context\n", tc);
        pqh_test_failures++;
    }
    if (PQH_SIG_verify(s, other, sizeof(other) - 1, v->sig, v->sig_len, v->ctx, v->ctx_len,
                       v->pk) != PQH_ERR_VERIFY) {
        fprintf(stderr, "tcId %s: the signature verifies over another message\n", tc);
        pqh_test_failures++;
    }
    if (PQH_SIG_sign(s, sig2, &sig2_len, v->msg, v->msg_len, v->ctx, v->ctx_len, v->sk) !=
            PQH_SUCCESS ||
        PQH_SIG_verify(s, v->msg, v->msg_len, sig2, sig2_len, v->ctx, v->ctx_len, v->pk) !=
            PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: a fresh signature with sk does not verify with pk\n", tc);
        pqh_test_failures++;
    }
    if (strcmp(s->construction, "rfc10073") == 0) {
        check_pk_from_sk(s->method_name, v);
    }
}

/**
 * Checks a record with randomness: key generation and signing replayed, then the values.
 *
 * @param s the algorithm
 * @param v the record
 */
static void check_replay(const PQH_SIG *s, const VALUES *v) {
    static uint8_t pk[MAX_LEN], sk[MAX_LEN], sig[PQH_SIG_MAX_LENGTH_SIGNATURE];
    size_t used = 0, sig_len = 0;
    PQH_STATUS ret;
    int ok;

    pqh_test_rng_replay(v->keygen_rand, v->keygen_rand_len);
    ret = PQH_SIG_keypair(s, pk, sk);
    ok = pqh_test_rng_replay_end(&used) && ret == PQH_SUCCESS;
    if (!ok) {
        fprintf(stderr, "tcId %s: key generation %s (%zu of %zu random bytes)\n", tc,
                ret != PQH_SUCCESS ? "failed" : "took another amount of randomness", used,
                v->keygen_rand_len);
        pqh_test_failures++;
    }
    if (ok && same("pk", pk, s->length_public_key, v->pk, v->pk_len) &&
        same("sk", sk, s->length_secret_key, v->sk, v->sk_len)) {
        pqh_test_rng_replay(v->sign_rand, v->sign_rand_len);
        ret = PQH_SIG_sign(s, sig, &sig_len, v->msg, v->msg_len, v->ctx, v->ctx_len, v->sk);
        if (!pqh_test_rng_replay_end(&used) || ret != PQH_SUCCESS) {
            fprintf(stderr, "tcId %s: signing %s (%zu of %zu random bytes)\n", tc,
                    ret != PQH_SUCCESS ? "failed" : "took another amount of randomness", used,
                    v->sign_rand_len);
            pqh_test_failures++;
        } else {
            (void)same("sig", sig, sig_len, v->sig, v->sig_len);
        }
    }
    check_values(s, v);
}

/**
 * Reads a record's values.
 *
 * @param s the algorithm
 * @param r the record
 * @param[out] v its values
 * @return 1 if every field is present, valid and of the algorithm's size; 0 otherwise
 *         (reported).
 */
static int read_values(const PQH_SIG *s, const PQH_RSP *r, VALUES *v) {
    int ok = field(r, "pk", v->pk, MAX_LEN, &v->pk_len) &&
             field(r, "sk", v->sk, MAX_LEN, &v->sk_len) &&
             field(r, "msg", v->msg, MSG_MAX_LEN, &v->msg_len) &&
             field(r, "ctx", v->ctx, sizeof(v->ctx), &v->ctx_len) &&
             field(r, "sig", v->sig, sizeof(v->sig), &v->sig_len);

    v->has_rand = pqh_rsp_get(r, "keygen_rand") != NULL || pqh_rsp_get(r, "sign_rand") != NULL;
    if (ok && v->has_rand) {
        ok = field(r, "keygen_rand", v->keygen_rand, RAND_MAX_LEN, &v->keygen_rand_len) &&
             field(r, "sign_rand", v->sign_rand, RAND_MAX_LEN, &v->sign_rand_len);
    }
    if (ok && (v->pk_len != s->length_public_key || v->sk_len != s->length_secret_key ||
               v->sig_len == 0 || v->sig_len > s->length_signature)) {
        fprintf(stderr, "tcId %s: sizes %zu/%zu/%zu, expected %zu/%zu/at most %zu\n", tc, v->pk_len,
                v->sk_len, v->sig_len, s->length_public_key, s->length_secret_key,
                s->length_signature);
        pqh_test_failures++;
        ok = 0;
    }
    return ok;
}

/**
 * Checks a known-answer file.
 *
 * @param path the file
 * @return The process exit status: TEST_RESULT(), 77 if the algorithm is not in this build, 2 if
 *         the file cannot be read.
 */
static int check_file(const char *path) {
    static const uint8_t zero[48] = {0};
    const char *name;
    PQH_SIG *s;
    PQH_RSP r;
    int n, cases = 0;

    if (!pqh_rsp_open(&r, path)) {
        fprintf(stderr, "%s: cannot read\n", path);
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (name = pqh_rsp_get(&r, "algorithm")) == NULL) {
        fprintf(stderr, "%s: missing algorithm record\n", path);
        pqh_rsp_close(&r);
        return 2;
    }
    CHECK_EQ_INT(pqh_test_rng_begin(zero), PQH_SUCCESS);
    if (!PQH_SIG_alg_is_enabled(name)) {
        printf("%s not in this build: skipped\n", name);
        pqh_rsp_close(&r);
        pqh_test_rng_end();
        return 77;
    }
    s = PQH_SIG_new(name);
    CHECK(s != NULL);
    while (s != NULL && (n = pqh_rsp_next(&r)) > 0) {
        tc = pqh_rsp_get(&r, "tcId") != NULL ? pqh_rsp_get(&r, "tcId") : "?";
        if (read_values(s, &r, &rec)) {
            if (rec.has_rand) {
                check_replay(s, &rec);
            } else {
                check_values(s, &rec);
            }
        }
        cases++;
    }
    CHECK(cases > 0);
    printf("%s: %d records\n", name, cases);
    PQH_SIG_free(s);
    pqh_rsp_close(&r);
    pqh_test_rng_end();
    return TEST_RESULT();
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
    fprintf(f, len > 0 ? "%s = " : "%s =", key);
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%02x", p[i]);
    }
    fputc('\n', f);
}

/**
 * Computes one record with randomness from a seed, recording the randomness each operation
 * takes.
 *
 * @param s the algorithm
 * @param seed the DRBG's 48-byte seed
 * @param[out] v the record
 * @return 1 on success, 0 if an operation failed, took more randomness than recorded, or the
 *         signature does not verify.
 */
static int compute(const PQH_SIG *s, const uint8_t seed[48], VALUES *v) {
    int ok;

    v->msg_len = sizeof(kat_msg) - 1;
    memcpy(v->msg, kat_msg, v->msg_len);
    v->ctx_len = s->length_ctx_str_max >= sizeof(kat_ctx) ? sizeof(kat_ctx) : 0;
    memcpy(v->ctx, kat_ctx, v->ctx_len);
    pqh_test_drbg_init(seed);
    pqh_test_rng_record(v->keygen_rand, RAND_MAX_LEN);
    ok = PQH_SIG_keypair(s, v->pk, v->sk) == PQH_SUCCESS;
    v->keygen_rand_len = pqh_test_rng_record_end();
    pqh_test_rng_record(v->sign_rand, RAND_MAX_LEN);
    ok = ok && PQH_SIG_sign(s, v->sig, &v->sig_len, v->msg, v->msg_len, v->ctx, v->ctx_len,
                            v->sk) == PQH_SUCCESS;
    v->sign_rand_len = pqh_test_rng_record_end();
    v->pk_len = s->length_public_key;
    v->sk_len = s->length_secret_key;
    v->has_rand = 1;
    return ok && v->keygen_rand_len != (size_t)-1 && v->sign_rand_len != (size_t)-1 &&
           PQH_SIG_verify(s, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk) ==
               PQH_SUCCESS;
}

/**
 * Whether two computed records are equal.
 *
 * @param a one record
 * @param b the other
 * @return 1 if every value and randomness is equal.
 */
static int equal(const VALUES *a, const VALUES *b) {
    return a->keygen_rand_len == b->keygen_rand_len && a->sign_rand_len == b->sign_rand_len &&
           a->sig_len == b->sig_len &&
           memcmp(a->keygen_rand, b->keygen_rand, a->keygen_rand_len) == 0 &&
           memcmp(a->sign_rand, b->sign_rand, a->sign_rand_len) == 0 &&
           memcmp(a->pk, b->pk, a->pk_len) == 0 && memcmp(a->sk, b->sk, a->sk_len) == 0 &&
           memcmp(a->sig, b->sig, a->sig_len) == 0;
}

/**
 * A file name: lower case, other runs of characters "_" (scripts/generate.py, dir_name()).
 *
 * @param name the algorithm
 * @param[out] out the file name, without extension
 * @param cap its capacity
 */
static void dir_name(const char *name, char *out, size_t cap) {
    size_t o = 0;
    int pending = 0;

    for (const char *p = name; *p != '\0' && o + 2 < cap; p++) {
        char c = *p >= 'A' && *p <= 'Z' ? (char)(*p - 'A' + 'a') : *p;

        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            if (pending && o > 0) {
                out[o++] = '_';
            }
            out[o++] = c;
            pending = 0;
        } else {
            pending = 1;
        }
    }
    out[o] = '\0';
}

/**
 * Writes the records of every enabled algorithm (usage above).
 *
 * @param path the output file
 * @return The process exit status: TEST_RESULT(), or 1 if the file cannot be written.
 */
static int write_all(const char *path) {
    static const uint8_t zero[48] = {0};
    FILE *f = fopen(path, "w");
    size_t written = 0;

    if (f == NULL) {
        fprintf(stderr, "%s: cannot write\n", path);
        return 1;
    }
    CHECK_EQ_INT(pqh_test_rng_begin(zero), PQH_SUCCESS);
    for (size_t i = 0; i < PQH_SIG_alg_count(); i++) {
        const char *name = PQH_SIG_alg_identifier(i);
        PQH_SIG *s = PQH_SIG_new(name);
        char text[160], file[128];
        uint8_t seed[48];
        unsigned int len = 0;
        int n = snprintf(text, sizeof(text), "pqhybrid kat:%s", name);

        CHECK(s != NULL && n > 0 && (size_t)n < sizeof(text));
        CHECK(EVP_Digest(text, (size_t)n, seed, &len, EVP_sha384(), NULL) == 1 && len == 48);
        if (s == NULL) {
            continue;
        }
        tc = name;
        if (!compute(s, seed, &run1) || !compute(s, seed, &run2) || !equal(&run1, &run2)) {
            fprintf(stderr, "%s: an operation failed or is not deterministic\n", name);
            pqh_test_failures++;
            PQH_SIG_free(s);
            continue;
        }
        dir_name(name, file, sizeof(file));
        fprintf(f, "file = sig/%s/%s-pqhybrid.rsp\nalgorithm = %s\ntcId = pqhybrid-0\n",
                s->construction, file, name);
        hex_line(f, "keygen_rand", run1.keygen_rand, run1.keygen_rand_len);
        hex_line(f, "pk", run1.pk, run1.pk_len);
        hex_line(f, "sk", run1.sk, run1.sk_len);
        hex_line(f, "msg", run1.msg, run1.msg_len);
        hex_line(f, "ctx", run1.ctx, run1.ctx_len);
        hex_line(f, "sign_rand", run1.sign_rand, run1.sign_rand_len);
        hex_line(f, "sig", run1.sig, run1.sig_len);
        fputc('\n', f);
        written++;
        PQH_SIG_free(s);
    }
    pqh_test_rng_end();
    if (fclose(f) != 0) {
        fprintf(stderr, "%s: write failed\n", path);
        pqh_test_failures++;
    }
    printf("%s: %zu records\n", path, written);
    return TEST_RESULT();
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--write") == 0) {
        return write_all(argv[2]);
    }
    if (argc != 2) {
        fprintf(stderr, "usage: test_sig_vectors <file.rsp> | --write <out>\n");
        return 2;
    }
    return check_file(argv[1]);
}
