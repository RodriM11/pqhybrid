/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a hybrid KEM known-answer file (.rsp) against the algorithm it names, through the public
 * API (docs/DESIGN.md, section 15.2). The file is either imported from the algorithm's
 * specification (scripts/vectors/hybrid_kem.py) or built by pqhybrid (<name>-pqhybrid.rsp,
 * scripts/update_kats.py). Every record is checked the same way, as far as its fields allow:
 *
 *   - a record with randomness (keygen_rand, encaps_rand): in deterministic mode
 *     (tests/common/test_rng.h), key generation run on keygen_rand gives pk and sk, and
 *     encapsulation to pk run on encaps_rand gives ct and ss; each operation takes exactly the
 *     recorded bytes;
 *   - every record: the sizes are the algorithm's, decapsulating ct with sk gives ss, and pk
 *     belongs to sk (a fresh encapsulation to pk decapsulates with sk to the same secret); for
 *     the LAMPS composite KEMs, pk is the one sk gives: the ML-KEM key pair of the seed, and the
 *     traditional public key of the traditional private key;
 *   - a record with a combiner (key combiners, docs/DESIGN.md, section 6.4) holds only the
 *     combined ss: the algorithm with that combiner, run on the randomness of the file's first
 *     record, gives that record's pk, sk and ct and this ss, and decapsulation gives it too.
 *
 * Usage:
 *   test_kem_vectors <file.rsp>     checks a file; an algorithm not in this build is skipped
 *                                   (exit 77)
 *   test_kem_vectors --write <out>  writes one record with randomness for every enabled
 *                                   algorithm, and one per key combiner for a raw-secret one,
 *                                   each block preceded by its file
 *                                   ("file = kem/<construction>/<name>-pqhybrid.rsp"), for
 *                                   scripts/update_kats.py
 *
 * A written algorithm's randomness comes from the NIST DRBG seeded with
 * SHA-384("pqhybrid kat:" || algorithm), and each written record is computed twice and must agree
 * (deterministic mode leaves no other random source). */

#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>

#include <pqhybrid/pqhybrid.h>

#include "common/component_kem/component_kem.h"
#include "common/components/ec_scalar.h"

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "../common/test_rng.h"

/* Longest value of any algorithm (FrodoKEM's keys reach tens of KB). */
#define MAX_LEN                                                                                    \
    (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_CIPHERTEXT                                 \
         ? (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_SECRET_KEY                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY)                                                   \
         : (PQH_KEM_MAX_LENGTH_CIPHERTEXT > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_CIPHERTEXT                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY))
/* Longest randomness of one operation (NTRU-HPS-4096-821 with P-384 draws about 4 KB). */
#define RAND_MAX_LEN 16384

/* A record's values. */
typedef struct {
    uint8_t pk[MAX_LEN], sk[MAX_LEN], ct[MAX_LEN], ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET];
    uint8_t keygen_rand[RAND_MAX_LEN], encaps_rand[RAND_MAX_LEN];
    size_t pk_len, sk_len, ct_len, ss_len, keygen_rand_len, encaps_rand_len;
    int has_rand;
} VALUES;

static VALUES rec, first, run1, run2;
static uint8_t got[MAX_LEN], ct2[MAX_LEN], ss2[PQH_KEM_MAX_LENGTH_SHARED_SECRET];
static const char *tc = "";

/**
 * Decodes a hex field of a record.
 *
 * @param r the record
 * @param key field name
 * @param[out] out decoded bytes
 * @param max capacity of out
 * @param[out] len the decoded length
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
 * @param b the record's bytes
 * @param len their length
 * @return 1 if equal, 0 otherwise (reported).
 */
static int same(const char *what, const uint8_t *a, const uint8_t *b, size_t len) {
    size_t i = 0;

    if (memcmp(a, b, len) == 0) {
        return 1;
    }
    while (a[i] == b[i]) {
        i++;
    }
    fprintf(stderr, "tcId %s: %s differs from the known answer at byte %zu\n", tc, what, i);
    pqh_test_failures++;
    return 0;
}

/**
 * Runs key generation on recorded randomness.
 *
 * @param kem the algorithm
 * @param v the record (its keygen_rand)
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return 1 if key generation succeeded and took exactly keygen_rand, 0 otherwise (reported).
 */
static int replay_keypair(const PQH_KEM *kem, const VALUES *v, uint8_t *pk, uint8_t *sk) {
    size_t used = 0;
    PQH_STATUS ret;

    pqh_test_rng_replay(v->keygen_rand, v->keygen_rand_len);
    ret = PQH_KEM_keypair(kem, pk, sk);
    if (!pqh_test_rng_replay_end(&used) || ret != PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: key generation %s (%zu of %zu random bytes)\n", tc,
                ret != PQH_SUCCESS ? "failed" : "took another amount of randomness", used,
                v->keygen_rand_len);
        pqh_test_failures++;
        return 0;
    }
    return 1;
}

/**
 * Runs encapsulation on recorded randomness.
 *
 * @param kem the algorithm
 * @param v the record (its encaps_rand)
 * @param[out] ct ciphertext
 * @param[out] ss shared secret
 * @param pk public key
 * @return 1 if encapsulation succeeded and took exactly encaps_rand, 0 otherwise (reported).
 */
static int replay_encaps(const PQH_KEM *kem, const VALUES *v, uint8_t *ct, uint8_t *ss,
                         const uint8_t *pk) {
    size_t used = 0;
    PQH_STATUS ret;

    pqh_test_rng_replay(v->encaps_rand, v->encaps_rand_len);
    ret = PQH_KEM_encaps(kem, ct, ss, pk);
    if (!pqh_test_rng_replay_end(&used) || ret != PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: encapsulation %s (%zu of %zu random bytes)\n", tc,
                ret != PQH_SUCCESS ? "failed" : "took another amount of randomness", used,
                v->encaps_rand_len);
        pqh_test_failures++;
        return 0;
    }
    return 1;
}

/* The LAMPS composite KEMs with components in pqhybrid, and their components. */
static const struct {
    const char *name;
    PQH_KEM_COMP_ID pq, classical;
} lamps[] = {
    {"MLKEM768-X25519-SHA3-256", PQH_COMP_ML_KEM_768, PQH_COMP_X25519},
    {"MLKEM768-ECDH-P256-SHA3-256", PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256},
    {"MLKEM768-ECDH-P384-SHA3-256", PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P384},
    {"MLKEM1024-ECDH-P384-SHA3-256", PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384},
    {"MLKEM1024-X448-SHA3-256", PQH_COMP_ML_KEM_1024, PQH_COMP_X448},
};

/**
 * Checks that pk is the public key sk gives (draft-ietf-lamps-pq-composite-kem, section 4):
 * the ML-KEM key pair generated from mlkemSeed gives mlkemPK, and tradSK gives tradPK.
 *
 * @param name the algorithm
 * @param v the record
 */
static void check_pk_from_sk(const char *name, const VALUES *v) {
    static uint8_t pk[MAX_LEN], sk[MAX_LEN];
    const PQH_KEM_COMP_META *pm, *pt;
    uint8_t d[56];
    size_t i;

    for (i = 0; i < sizeof(lamps) / sizeof(lamps[0]); i++) {
        if (strcmp(lamps[i].name, name) == 0) {
            break;
        }
    }
    if (i == sizeof(lamps) / sizeof(lamps[0])) {
        fprintf(stderr, "%s: no component table entry\n", name);
        pqh_test_failures++;
        return;
    }
    pm = pqh_kem_comp_meta(lamps[i].pq);
    pt = pqh_kem_comp_meta(lamps[i].classical);
    if (pqh_comp_kem_keypair_from_seed(lamps[i].pq, pk, sk, v->sk) != PQH_SUCCESS ||
        memcmp(pk, v->pk, pm->pk_len) != 0) {
        fprintf(stderr, "tcId %s: mlkemSeed does not give mlkemPK\n", tc);
        pqh_test_failures++;
    }
    if (lamps[i].classical == PQH_COMP_X25519 || lamps[i].classical == PQH_COMP_X448) {
        memcpy(d, v->sk + 64, pt->sk_len);
    } else if (pqh_ec_private_key_decode(lamps[i].classical == PQH_COMP_ECDH_P256 ? PQH_EC_P256
                                                                                  : PQH_EC_P384,
                                         d, v->sk + 64) != PQH_SUCCESS) {
        fprintf(stderr, "tcId %s: tradSK is not the expected ECPrivateKey\n", tc);
        pqh_test_failures++;
        return;
    }
    if (pqh_comp_kem_pk_from_sk(lamps[i].classical, pk, d) != PQH_SUCCESS ||
        memcmp(pk, v->pk + pm->pk_len, pt->pk_len) != 0) {
        fprintf(stderr, "tcId %s: tradSK does not give tradPK\n", tc);
        pqh_test_failures++;
    }
}

/**
 * The checks every record gets: decapsulation gives ss, and pk belongs to sk.
 *
 * @param kem the algorithm
 * @param v the record
 */
static void check_values(const PQH_KEM *kem, const VALUES *v) {
    if (PQH_KEM_decaps(kem, got, v->ct, v->sk) != PQH_SUCCESS ||
        memcmp(got, v->ss, kem->length_shared_secret) != 0) {
        fprintf(stderr, "tcId %s: decapsulation does not give the expected secret\n", tc);
        pqh_test_failures++;
    }
    if (PQH_KEM_encaps(kem, ct2, ss2, v->pk) != PQH_SUCCESS ||
        PQH_KEM_decaps(kem, got, ct2, v->sk) != PQH_SUCCESS ||
        memcmp(got, ss2, kem->length_shared_secret) != 0) {
        fprintf(stderr, "tcId %s: the public key does not match the secret key\n", tc);
        pqh_test_failures++;
    }
    if (strcmp(kem->construction, "lamps_composite_kem") == 0) {
        check_pk_from_sk(kem->method_name, v);
    }
}

/**
 * Reads a record's values.
 *
 * @param kem the algorithm
 * @param r the record
 * @param[out] v its values
 * @return 1 if every field is present, valid and of the algorithm's size; 0 otherwise
 *         (reported).
 */
static int read_values(const PQH_KEM *kem, const PQH_RSP *r, VALUES *v) {
    int ok = field(r, "pk", v->pk, MAX_LEN, &v->pk_len) &&
             field(r, "sk", v->sk, MAX_LEN, &v->sk_len) &&
             field(r, "ct", v->ct, MAX_LEN, &v->ct_len) &&
             field(r, "ss", v->ss, sizeof(v->ss), &v->ss_len);

    v->has_rand = pqh_rsp_get(r, "keygen_rand") != NULL || pqh_rsp_get(r, "encaps_rand") != NULL;
    if (ok && v->has_rand) {
        ok = field(r, "keygen_rand", v->keygen_rand, RAND_MAX_LEN, &v->keygen_rand_len) &&
             field(r, "encaps_rand", v->encaps_rand, RAND_MAX_LEN, &v->encaps_rand_len);
    }
    if (ok && (v->pk_len != kem->length_public_key || v->sk_len != kem->length_secret_key ||
               v->ct_len != kem->length_ciphertext || v->ss_len != kem->length_shared_secret)) {
        fprintf(stderr, "tcId %s: sizes %zu/%zu/%zu/%zu, expected %zu/%zu/%zu/%zu\n", tc, v->pk_len,
                v->sk_len, v->ct_len, v->ss_len, kem->length_public_key, kem->length_secret_key,
                kem->length_ciphertext, kem->length_shared_secret);
        pqh_test_failures++;
        ok = 0;
    }
    return ok;
}

/**
 * Checks a record with randomness: replay, then the values.
 *
 * @param kem the algorithm
 * @param v the record
 */
static void check_replay(const PQH_KEM *kem, const VALUES *v) {
    static uint8_t pk[MAX_LEN], sk[MAX_LEN], ct[MAX_LEN], ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET];

    if (replay_keypair(kem, v, pk, sk) && same("pk", pk, v->pk, v->pk_len) &&
        same("sk", sk, v->sk, v->sk_len) && replay_encaps(kem, v, ct, ss, v->pk)) {
        (void)(same("ct", ct, v->ct, v->ct_len) && same("ss", ss, v->ss, v->ss_len));
    }
    check_values(kem, v);
}

/**
 * Checks a combiner record: the algorithm with the combiner, run on the randomness of the file's
 * first record, gives that record's pk, sk and ct and the combined secret.
 *
 * @param name the algorithm
 * @param r the record
 */
static void check_combiner(const char *name, const PQH_RSP *r) {
    const char *combiner = pqh_rsp_get(r, "combiner");
    PQH_KEM *kem = PQH_KEM_new_with_combiner(name, combiner, NULL, 0);
    static uint8_t pk[MAX_LEN], sk[MAX_LEN], ct[MAX_LEN], ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET],
        want[PQH_KEM_MAX_LENGTH_SHARED_SECRET];
    size_t want_len = 0;

    if (kem == NULL) {
        fprintf(stderr, "tcId %s: no algorithm %s with combiner %s\n", tc, name, combiner);
        pqh_test_failures++;
        return;
    }
    if (!first.has_rand) {
        fprintf(stderr, "tcId %s: a combiner record needs a first record with randomness\n", tc);
        pqh_test_failures++;
    } else if (field(r, "ss", want, sizeof(want), &want_len)) {
        CHECK(want_len == kem->length_shared_secret);
        if (want_len == kem->length_shared_secret && replay_keypair(kem, &first, pk, sk) &&
            same("pk", pk, first.pk, first.pk_len) && same("sk", sk, first.sk, first.sk_len) &&
            replay_encaps(kem, &first, ct, ss, first.pk) &&
            same("ct", ct, first.ct, first.ct_len) && same("ss", ss, want, want_len)) {
            CHECK_EQ_INT(PQH_KEM_decaps(kem, ss, first.ct, first.sk), PQH_SUCCESS);
            (void)same("decapsulated ss", ss, want, want_len);
        }
    }
    PQH_KEM_free(kem);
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
    PQH_KEM *kem;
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
    if (!PQH_KEM_alg_is_enabled(name)) {
        printf("%s not in this build: skipped\n", name);
        pqh_rsp_close(&r);
        pqh_test_rng_end();
        return 77;
    }
    kem = PQH_KEM_new(name);
    CHECK(kem != NULL);
    first.has_rand = 0;
    while (kem != NULL && (n = pqh_rsp_next(&r)) > 0) {
        tc = pqh_rsp_get(&r, "tcId") != NULL ? pqh_rsp_get(&r, "tcId") : "?";
        if (pqh_rsp_get(&r, "combiner") != NULL) {
            check_combiner(name, &r);
        } else if (read_values(kem, &r, &rec)) {
            if (cases == 0) {
                first = rec;
            }
            if (rec.has_rand) {
                check_replay(kem, &rec);
            } else {
                check_values(kem, &rec);
            }
        }
        cases++;
    }
    CHECK(cases > 0);
    printf("%s: %d records\n", name, cases);
    PQH_KEM_free(kem);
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
    fprintf(f, "%s = ", key);
    for (size_t i = 0; i < len; i++) {
        fprintf(f, "%02x", p[i]);
    }
    fputc('\n', f);
}

/**
 * Computes one record with randomness from a seed, recording the randomness each operation
 * takes.
 *
 * @param kem the algorithm
 * @param seed the DRBG's 48-byte seed
 * @param[out] v the record
 * @return 1 on success, 0 if an operation failed or took more randomness than recorded.
 */
static int compute(const PQH_KEM *kem, const uint8_t seed[48], VALUES *v) {
    int ok;

    pqh_test_drbg_init(seed);
    pqh_test_rng_record(v->keygen_rand, RAND_MAX_LEN);
    ok = PQH_KEM_keypair(kem, v->pk, v->sk) == PQH_SUCCESS;
    v->keygen_rand_len = pqh_test_rng_record_end();
    pqh_test_rng_record(v->encaps_rand, RAND_MAX_LEN);
    ok = ok && PQH_KEM_encaps(kem, v->ct, v->ss, v->pk) == PQH_SUCCESS;
    v->encaps_rand_len = pqh_test_rng_record_end();
    v->pk_len = kem->length_public_key;
    v->sk_len = kem->length_secret_key;
    v->ct_len = kem->length_ciphertext;
    v->ss_len = kem->length_shared_secret;
    v->has_rand = 1;
    return ok && v->keygen_rand_len != (size_t)-1 && v->encaps_rand_len != (size_t)-1 &&
           PQH_KEM_decaps(kem, got, v->ct, v->sk) == PQH_SUCCESS &&
           memcmp(got, v->ss, v->ss_len) == 0;
}

/**
 * Whether two computed records are equal.
 *
 * @param a one record
 * @param b the other
 * @return 1 if every value and randomness is equal.
 */
static int equal(const VALUES *a, const VALUES *b) {
    return a->keygen_rand_len == b->keygen_rand_len && a->encaps_rand_len == b->encaps_rand_len &&
           memcmp(a->keygen_rand, b->keygen_rand, a->keygen_rand_len) == 0 &&
           memcmp(a->encaps_rand, b->encaps_rand, a->encaps_rand_len) == 0 &&
           memcmp(a->pk, b->pk, a->pk_len) == 0 && memcmp(a->sk, b->sk, a->sk_len) == 0 &&
           memcmp(a->ct, b->ct, a->ct_len) == 0 && memcmp(a->ss, b->ss, a->ss_len) == 0;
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
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        PQH_KEM *kem = PQH_KEM_new(name);
        char text[160], file[128];
        uint8_t seed[48];
        unsigned int len = 0;
        int n = snprintf(text, sizeof(text), "pqhybrid kat:%s", name);

        CHECK(kem != NULL && n > 0 && (size_t)n < sizeof(text));
        CHECK(EVP_Digest(text, (size_t)n, seed, &len, EVP_sha384(), NULL) == 1 && len == 48);
        if (kem == NULL) {
            continue;
        }
        tc = name;
        if (!compute(kem, seed, &run1) || !compute(kem, seed, &run2) || !equal(&run1, &run2)) {
            fprintf(stderr, "%s: an operation failed or is not deterministic\n", name);
            pqh_test_failures++;
            PQH_KEM_free(kem);
            continue;
        }
        dir_name(name, file, sizeof(file));
        fprintf(f, "file = kem/%s/%s-pqhybrid.rsp\nalgorithm = %s\ntcId = pqhybrid-0\n",
                kem->construction, file, name);
        hex_line(f, "keygen_rand", run1.keygen_rand, run1.keygen_rand_len);
        hex_line(f, "pk", run1.pk, run1.pk_len);
        hex_line(f, "sk", run1.sk, run1.sk_len);
        hex_line(f, "encaps_rand", run1.encaps_rand, run1.encaps_rand_len);
        hex_line(f, "ct", run1.ct, run1.ct_len);
        hex_line(f, "ss", run1.ss, run1.ss_len);
        fputc('\n', f);
        written++;
        for (size_t j = 0; kem->raw_shared_secret && j < PQH_KEM_combiner_count(); j++) {
            const char *combiner = PQH_KEM_combiner_identifier(j);
            PQH_KEM *combined = PQH_KEM_new_with_combiner(name, combiner, NULL, 0);

            CHECK(combined != NULL);
            if (combined == NULL || !compute(combined, seed, &run2) ||
                memcmp(run2.pk, run1.pk, run1.pk_len) != 0 ||
                memcmp(run2.ct, run1.ct, run1.ct_len) != 0) {
                fprintf(stderr, "%s with %s: failed, or other keys or ciphertext\n", name,
                        combiner);
                pqh_test_failures++;
            } else {
                fprintf(f, "file = kem/%s/%s-pqhybrid.rsp\nalgorithm = %s\n", kem->construction,
                        file, name);
                fprintf(f, "tcId = pqhybrid-%s\ncombiner = %s\n", combiner, combiner);
                hex_line(f, "ss", run2.ss, run2.ss_len);
                fputc('\n', f);
                written++;
            }
            PQH_KEM_free(combined);
        }
        PQH_KEM_free(kem);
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
        fprintf(stderr, "usage: test_kem_vectors <file.rsp> | --write <out>\n");
        return 2;
    }
    return check_file(argv[1]);
}
