/* SPDX-License-Identifier: Apache-2.0 */

/* Runs a hybrid KEM known-answer file (.rsp) against the algorithm it names, through the public
 * API (docs/DESIGN.md, section 15.2). The file is the specification's (scripts/vectors/
 * hybrid_kem.py, scripts/vectors/oqsprovider.c) or, where the specification publishes none,
 * pqhybrid's (scripts/update_kats.py). For each record (pk, sk, ct, ss):
 *
 *   - the sizes of pk, sk, ct and ss are the algorithm's;
 *   - decapsulating ct with sk gives ss;
 *   - pk belongs to sk: a fresh encapsulation to pk decapsulates with sk to the same secret (the
 *     combiners bind the traditional public key, and ML-KEM rejects implicitly otherwise).
 *
 * Usage:
 *   test_kem_vectors <file.rsp>     checks a file; an algorithm not in this build is skipped
 *                                   (exit 77)
 *   test_kem_vectors --write <out>  writes one record for every enabled algorithm, preceded by
 *                                   its file ("file = kem/<construction>/<name>.rsp"), for
 *                                   scripts/update_kats.py; each record passes the checks above
 *                                   before it is written */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"

/* Longest value of any algorithm (FrodoKEM's keys reach tens of KB). */
#define MAX_LEN                                                                                    \
    (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_CIPHERTEXT                                 \
         ? (PQH_KEM_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_SECRET_KEY                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY)                                                   \
         : (PQH_KEM_MAX_LENGTH_CIPHERTEXT > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                          \
                ? PQH_KEM_MAX_LENGTH_CIPHERTEXT                                                    \
                : PQH_KEM_MAX_LENGTH_PUBLIC_KEY))

static uint8_t pk[MAX_LEN], sk[MAX_LEN], ct[MAX_LEN], ss[MAX_LEN], got[MAX_LEN], ct2[MAX_LEN],
    ss2[MAX_LEN];

/**
 * Decodes a hex field of a record.
 *
 * @param r the record
 * @param key field name
 * @param[out] out decoded bytes, at most MAX_LEN
 * @return The decoded length; 0 (and a failure) if the field is missing or not hex.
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
 * Runs one vector.
 *
 * @param kem the algorithm
 * @param r the record
 */
static void run(const PQH_KEM *kem, const PQH_RSP *r) {
    const char *tc = pqh_rsp_get(r, "tcId");
    size_t pk_len = field(r, "pk", pk), sk_len = field(r, "sk", sk), ct_len = field(r, "ct", ct),
           ss_len = field(r, "ss", ss);

    if (pk_len != kem->length_public_key || sk_len != kem->length_secret_key ||
        ct_len != kem->length_ciphertext || ss_len != kem->length_shared_secret) {
        fprintf(stderr, "tcId %s: sizes %zu/%zu/%zu/%zu, expected %zu/%zu/%zu/%zu\n", tc, pk_len,
                sk_len, ct_len, ss_len, kem->length_public_key, kem->length_secret_key,
                kem->length_ciphertext, kem->length_shared_secret);
        pqh_test_failures++;
        return;
    }
    if (PQH_KEM_decaps(kem, got, ct, sk) != PQH_SUCCESS || memcmp(got, ss, ss_len) != 0) {
        fprintf(stderr, "tcId %s: decapsulation does not give the expected secret\n", tc);
        pqh_test_failures++;
    }
    if (PQH_KEM_encaps(kem, ct2, ss2, pk) != PQH_SUCCESS ||
        PQH_KEM_decaps(kem, got, ct2, sk) != PQH_SUCCESS || memcmp(got, ss2, ss_len) != 0) {
        fprintf(stderr, "tcId %s: the public key does not match the secret key\n", tc);
        pqh_test_failures++;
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
 * Writes one record for every enabled algorithm: a key pair and an encapsulation to it, with the
 * library's normal randomness. A record is written only if decapsulation gives its secret.
 *
 * @param path the output file
 * @return 0 if every enabled algorithm was written, 1 otherwise.
 */
static int write_all(const char *path) {
    FILE *f = fopen(path, "w");
    char file[160];
    size_t i;
    int failed = 0;

    if (f == NULL) {
        fprintf(stderr, "%s: cannot write\n", path);
        return 1;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        PQH_KEM *kem;

        if (!PQH_KEM_alg_is_enabled(name) || (kem = PQH_KEM_new(name)) == NULL) {
            continue;
        }
        if (PQH_KEM_keypair(kem, pk, sk) != PQH_SUCCESS ||
            PQH_KEM_encaps(kem, ct, ss, pk) != PQH_SUCCESS ||
            PQH_KEM_decaps(kem, got, ct, sk) != PQH_SUCCESS ||
            memcmp(got, ss, kem->length_shared_secret) != 0) {
            fprintf(stderr, "%s: the generated record does not decapsulate\n", name);
            failed = 1;
        } else {
            file_name(file, sizeof(file), name);
            fprintf(f, "file = kem/%s/%s\nalgorithm = %s\ntcId = pqhybrid-0\n", kem->construction,
                    file, name);
            hex_line(f, "pk", pk, kem->length_public_key);
            hex_line(f, "sk", sk, kem->length_secret_key);
            hex_line(f, "ct", ct, kem->length_ciphertext);
            hex_line(f, "ss", ss, kem->length_shared_secret);
            fputc('\n', f);
        }
        PQH_KEM_free(kem);
    }
    PQH_destroy();
    return fclose(f) == 0 && !failed ? 0 : 1;
}

int main(int argc, char **argv) {
    PQH_RSP r;
    const char *name;
    PQH_KEM *kem;
    int n, cases = 0;

    if (argc == 3 && strcmp(argv[1], "--write") == 0) {
        return write_all(argv[2]);
    }
    if (argc != 2 || !pqh_rsp_open(&r, argv[1])) {
        fprintf(stderr, "usage: test_kem_vectors <file.rsp> | --write <out>\n");
        return 2;
    }
    if (pqh_rsp_next(&r) <= 0 || (name = pqh_rsp_get(&r, "algorithm")) == NULL) {
        fprintf(stderr, "%s: missing algorithm record\n", argv[1]);
        pqh_rsp_close(&r);
        return 2;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    if (!PQH_KEM_alg_is_enabled(name)) {
        printf("%s not in this build: skipped\n", name);
        pqh_rsp_close(&r);
        PQH_destroy();
        return 77;
    }
    kem = PQH_KEM_new(name);
    CHECK(kem != NULL);
    while (kem != NULL && (n = pqh_rsp_next(&r)) > 0) {
        run(kem, &r);
        cases++;
    }
    CHECK(cases > 0);
    printf("%s: %d vectors\n", name, cases);
    PQH_KEM_free(kem);
    pqh_rsp_close(&r);
    PQH_destroy();
    return TEST_RESULT();
}
