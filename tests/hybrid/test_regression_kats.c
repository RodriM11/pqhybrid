/* SPDX-License-Identifier: Apache-2.0 */

/* Regression known answers (docs/DESIGN.md, sections 10.3 and 15.2): every enabled algorithm,
 * and every raw-secret KEM algorithm with every key combiner, run in deterministic mode
 * (tests/common/test_rng.h), each from its own seed:
 *
 *   - KEM: key generation, encapsulation, decapsulation (which must give the encapsulated
 *     secret); the value is SHA-256(pk || sk || ct || ss);
 *   - signature: key generation, signing a fixed message under a 16-byte context (none if the
 *     algorithm takes no context), verification; the value is SHA-256(pk || sk || signature).
 *
 * The seed of an entry is SHA-384("pqhybrid regression:" || algorithm || ":" || combiner), with
 * "-" for no combiner, as the DRBG's 48-byte entropy input. Every entry runs twice and must give
 * the same value: the deterministic mode leaves no other random source.
 *
 * The values are compared with the committed file given as the first argument (one per PQ
 * backend, tests/kat_regression/<backend>.txt), when it was generated with the backend
 * versions loaded now; otherwise only the determinism is checked, and the test says so. An
 * enabled entry missing from a matching file fails. With "--write <file>" the test writes the
 * file instead (scripts/update_kats.py).
 *
 * The first lines of the DRBG's NIST self-test (the seed of the first entry of every NIST PQC
 * .rsp file) and the routing of each random source are checked first.
 *
 * With PQH_TEST_QUICK set (Valgrind), only the first algorithm of each construction, and of the
 * combiners the first raw-secret algorithm, run; nothing is compared. */

#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "../common/test_rng.h"
#include "common/backend/openssl_helpers.h"
#include "common/rand/rand.h"
#if defined(PQH_HAVE_BACKEND_LIBOQS)
#include <oqs/oqs.h>
#endif

#define MAX_ENTRIES  512
#define NAME_MAX_LEN 96
#define PK_MAX                                                                                     \
    (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                                 \
         ? PQH_SIG_MAX_LENGTH_PUBLIC_KEY                                                           \
         : PQH_KEM_MAX_LENGTH_PUBLIC_KEY)
#define SK_MAX                                                                                     \
    (PQH_SIG_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_SECRET_KEY                                 \
         ? PQH_SIG_MAX_LENGTH_SECRET_KEY                                                           \
         : PQH_KEM_MAX_LENGTH_SECRET_KEY)

/* One known answer. */
typedef struct {
    char name[NAME_MAX_LEN];     /* algorithm */
    char combiner[NAME_MAX_LEN]; /* key combiner, or "-" */
    char value[65];              /* SHA-256, hex */
} ENTRY;

static ENTRY committed[MAX_ENTRIES], computed[MAX_ENTRIES];
static size_t n_committed = 0, n_computed = 0;
static char committed_versions[2][512];

static uint8_t pk[PK_MAX], sk[SK_MAX], ct[PQH_KEM_MAX_LENGTH_CIPHERTEXT],
    sig[PQH_SIG_MAX_LENGTH_SIGNATURE], ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET],
    ss2[PQH_KEM_MAX_LENGTH_SHARED_SECRET];
static const uint8_t msg[] = "pqhybrid regression message";

/**
 * The backend versions loaded now, as written in a values file.
 *
 * @param[out] openssl e.g. "openssl 3.5.10"
 * @param[out] liboqs e.g. "liboqs 0.17.0", or "liboqs -" without the liboqs backend
 */
static void loaded_versions(char openssl[64], char liboqs[64]) {
    snprintf(openssl, 64, "openssl %s", OpenSSL_version(OPENSSL_VERSION_STRING));
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    snprintf(liboqs, 64, "liboqs %s", OQS_version());
#else
    snprintf(liboqs, 64, "liboqs -");
#endif
}

/**
 * The seed of an entry (file comment).
 *
 * @param name algorithm
 * @param combiner key combiner, or "-"
 * @param[out] seed 48 bytes
 */
static void entry_seed(const char *name, const char *combiner, uint8_t seed[48]) {
    char text[2 * NAME_MAX_LEN + 32];
    unsigned int len = 0;
    int n = snprintf(text, sizeof(text), "pqhybrid regression:%s:%s", name, combiner);

    CHECK(n > 0 && (size_t)n < sizeof(text));
    CHECK(EVP_Digest(text, (size_t)n, seed, &len, EVP_sha384(), NULL) == 1 && len == 48);
}

/**
 * SHA-256 of up to four buffers, in hex.
 *
 * @param parts the buffers
 * @param lens their lengths
 * @param n number of buffers
 * @param[out] hex 65 bytes, NUL-terminated
 */
static void sha256_hex(const uint8_t *const *parts, const size_t *lens, size_t n, char hex[65]) {
    uint8_t md[32];
    unsigned int len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;

    for (size_t i = 0; ok && i < n; i++) {
        ok = EVP_DigestUpdate(ctx, parts[i], lens[i]) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(ctx, md, &len) == 1 && len == 32;
    EVP_MD_CTX_free(ctx);
    CHECK(ok);
    for (size_t i = 0; i < 32; i++) {
        snprintf(hex + 2 * i, 3, "%02x", md[i]);
    }
}

/**
 * Runs a KEM object once from a seed.
 *
 * @param kem the object
 * @param seed 48 bytes
 * @param[out] hex the value, 65 bytes
 * @return 1 if every operation succeeded and decapsulation gave the encapsulated secret.
 */
static int run_kem(const PQH_KEM *kem, const uint8_t seed[48], char hex[65]) {
    const uint8_t *parts[4] = {pk, sk, ct, ss};
    size_t lens[4] = {kem->length_public_key, kem->length_secret_key, kem->length_ciphertext,
                      kem->length_shared_secret};
    int ok;

    pqh_test_drbg_init(seed);
    ok = PQH_KEM_keypair(kem, pk, sk) == PQH_SUCCESS &&
         PQH_KEM_encaps(kem, ct, ss, pk) == PQH_SUCCESS &&
         PQH_KEM_decaps(kem, ss2, ct, sk) == PQH_SUCCESS &&
         memcmp(ss, ss2, kem->length_shared_secret) == 0;
    sha256_hex(parts, lens, 4, hex);
    return ok;
}

/**
 * Runs a signature object once from a seed.
 *
 * @param s the object
 * @param seed 48 bytes
 * @param[out] hex the value, 65 bytes
 * @return 1 if key generation and signing succeeded and the signature verified.
 */
static int run_sig(const PQH_SIG *s, const uint8_t seed[48], char hex[65]) {
    static const uint8_t ctx[16] = {0x70, 0x71, 0x68, 0x79, 0x62, 0x72, 0x69, 0x64,
                                    0x2d, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x78, 0x74};
    size_t ctx_len = s->length_ctx_str_max >= sizeof(ctx) ? sizeof(ctx) : 0;
    size_t sig_len = 0;
    int ok;

    pqh_test_drbg_init(seed);
    ok = PQH_SIG_keypair(s, pk, sk) == PQH_SUCCESS &&
         PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg) - 1, ctx, ctx_len, sk) == PQH_SUCCESS &&
         PQH_SIG_verify(s, msg, sizeof(msg) - 1, sig, sig_len, ctx, ctx_len, pk) == PQH_SUCCESS;
    {
        const uint8_t *parts[3] = {pk, sk, sig};
        size_t lens[3] = {s->length_public_key, s->length_secret_key, sig_len};
        sha256_hex(parts, lens, 3, hex);
    }
    return ok;
}

/**
 * Records a computed entry, after running it twice and checking both runs agree.
 *
 * @param name algorithm
 * @param combiner key combiner, or "-"
 * @param kem the KEM object, or NULL
 * @param s the signature object, or NULL
 */
static void record(const char *name, const char *combiner, const PQH_KEM *kem, const PQH_SIG *s) {
    uint8_t seed[48];
    char first[65], second[65];
    int ok1, ok2;

    entry_seed(name, combiner, seed);
    ok1 = kem != NULL ? run_kem(kem, seed, first) : run_sig(s, seed, first);
    ok2 = kem != NULL ? run_kem(kem, seed, second) : run_sig(s, seed, second);
    if (!ok1 || !ok2 || strcmp(first, second) != 0) {
        fprintf(stderr, "%s %s: %s\n", name, combiner,
                ok1 && ok2 ? "not deterministic" : "an operation failed");
        pqh_test_failures++;
        return;
    }
    CHECK(n_computed < MAX_ENTRIES);
    if (n_computed < MAX_ENTRIES) {
        ENTRY *e = &computed[n_computed++];
        snprintf(e->name, sizeof(e->name), "%s", name);
        snprintf(e->combiner, sizeof(e->combiner), "%s", combiner);
        memcpy(e->value, first, sizeof(e->value));
    }
}

/**
 * Whether quick mode leaves an entry out: one of a construction already seen.
 *
 * @param construction the entry's construction, or its combiner for a combined entry
 * @return 1 to leave it out, 0 to run it (always 0 outside quick mode).
 */
static int quick_skip(const char *construction) {
    static const char *seen[64];
    static size_t n_seen = 0;

    if (!pqh_test_quick()) {
        return 0;
    }
    for (size_t i = 0; i < n_seen; i++) {
        if (strcmp(seen[i], construction) == 0) {
            return 1;
        }
    }
    if (n_seen < sizeof(seen) / sizeof(seen[0])) {
        seen[n_seen++] = construction;
    }
    return 0;
}

/**
 * Computes every entry of this build.
 */
static void compute_all(void) {
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        PQH_KEM *kem = PQH_KEM_new(name);

        CHECK(kem != NULL);
        if (kem == NULL) {
            continue;
        }
        if (!quick_skip(kem->construction)) {
            record(name, "-", kem, NULL);
        }
        for (size_t j = 0; kem->raw_shared_secret && j < PQH_KEM_combiner_count(); j++) {
            const char *combiner = PQH_KEM_combiner_identifier(j);
            PQH_KEM *combined = PQH_KEM_new_with_combiner(name, combiner, NULL, 0);

            CHECK(combined != NULL);
            if (combined != NULL && !quick_skip(combiner)) {
                record(name, combiner, combined, NULL);
            }
            PQH_KEM_free(combined);
        }
        PQH_KEM_free(kem);
    }
    for (size_t i = 0; i < PQH_SIG_alg_count(); i++) {
        const char *name = PQH_SIG_alg_identifier(i);
        PQH_SIG *s = PQH_SIG_new(name);

        CHECK(s != NULL);
        if (s != NULL && !quick_skip(s->construction)) {
            record(name, "-", NULL, s);
        }
        PQH_SIG_free(s);
    }
}

/**
 * Reads a values file: two version lines, then "algorithm combiner value" lines; lines starting
 * with "#" are comments.
 *
 * @param path the file
 * @return 1 if read, 0 if it cannot be opened or a line is malformed (reported).
 */
static int read_values(const char *path) {
    FILE *f = fopen(path, "r");
    char line[512];
    int versions = 0;

    if (f == NULL) {
        fprintf(stderr, "%s: cannot open\n", path);
        return 0;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        size_t len = strlen(line);

        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0 || line[0] == '#') {
            continue;
        }
        if (versions < 2) {
            snprintf(committed_versions[versions++], sizeof(committed_versions[0]), "%s", line);
            continue;
        }
        if (n_committed >= MAX_ENTRIES) {
            fprintf(stderr, "%s: more than %d entries\n", path, MAX_ENTRIES);
            fclose(f);
            return 0;
        }
        {
            ENTRY *e = &committed[n_committed];
            if (sscanf(line, "%95s %95s %64s", e->name, e->combiner, e->value) != 3 ||
                strlen(e->value) != 64) {
                fprintf(stderr, "%s: malformed line: %s\n", path, line);
                fclose(f);
                return 0;
            }
            n_committed++;
        }
    }
    fclose(f);
    if (versions < 2) {
        fprintf(stderr, "%s: no version lines\n", path);
        return 0;
    }
    return 1;
}

/**
 * Writes the values file of this build.
 *
 * @param path the file
 * @return 1 if written, 0 otherwise (reported).
 */
static int write_values(const char *path) {
    char openssl[64], liboqs[64];
    FILE *f = fopen(path, "w");

    if (f == NULL) {
        fprintf(stderr, "%s: cannot write\n", path);
        return 0;
    }
    loaded_versions(openssl, liboqs);
    fprintf(f,
            "# SPDX-License-Identifier: Apache-2.0\n"
            "# Regression known answers (docs/DESIGN.md, section 15.2), written by\n"
            "# scripts/update_kats.py: the backend versions they were generated with, then\n"
            "# per entry the algorithm, the key combiner (\"-\" for none) and SHA-256 of the\n"
            "# outputs (tests/hybrid/test_regression_kats.c).\n"
            "%s\n%s\n",
            openssl, liboqs);
    for (size_t i = 0; i < n_computed; i++) {
        fprintf(f, "%s %s %s\n", computed[i].name, computed[i].combiner, computed[i].value);
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "%s: write failed\n", path);
        return 0;
    }
    printf("%s: %zu entries\n", path, n_computed);
    return 1;
}

/**
 * Compares the computed entries with the committed ones.
 */
static void compare(void) {
    size_t matched = 0;

    for (size_t i = 0; i < n_computed; i++) {
        const ENTRY *c = &computed[i];
        const ENTRY *found = NULL;

        for (size_t j = 0; j < n_committed && found == NULL; j++) {
            if (strcmp(committed[j].name, c->name) == 0 &&
                strcmp(committed[j].combiner, c->combiner) == 0) {
                found = &committed[j];
            }
        }
        if (found == NULL) {
            fprintf(stderr, "%s %s: no committed value (run scripts/update_kats.py)\n", c->name,
                    c->combiner);
            pqh_test_failures++;
        } else if (strcmp(found->value, c->value) != 0) {
            fprintf(stderr, "%s %s: %s, committed %s\n", c->name, c->combiner, c->value,
                    found->value);
            pqh_test_failures++;
        } else {
            matched++;
        }
    }
    printf("%zu of %zu entries match the committed values\n", matched, n_computed);
}

/**
 * The DRBG's self-test, and the routing of each random source to it.
 */
static void check_rng(void) {
    static const char nist_seed[] = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abc"
                                    "fde7056a8c266f9ef97ed08541dbd2e1ffa1";
    uint8_t entropy[48], expect[48], got[48];

    for (size_t i = 0; i < sizeof(entropy); i++) {
        entropy[i] = (uint8_t)i;
    }
    /* the NIST PQC KAT generator: randombytes_init(0..47), then the first 48-byte seed */
    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(got, sizeof(got)));
    pqh_test_unhex(expect, sizeof(expect), nist_seed);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);

    /* each source gives the DRBG's next bytes */
    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(expect, sizeof(expect)));
    pqh_test_drbg_init(entropy);
    CHECK_EQ_INT(pqh_randombytes(got, sizeof(got)), PQH_SUCCESS);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    pqh_test_drbg_init(entropy);
    OQS_randombytes(got, sizeof(got));
    CHECK(memcmp(got, expect, sizeof(got)) == 0);
#endif
}

int main(int argc, char **argv) {
    static const uint8_t zero_seed[48] = {0};
    const char *write_path = NULL, *read_path = NULL;
    char openssl[64], liboqs[64];

    if (argc == 3 && strcmp(argv[1], "--write") == 0) {
        write_path = argv[2];
    } else if (argc == 2) {
        read_path = argv[1];
    } else {
        fprintf(stderr, "usage: %s <values file> | --write <values file>\n", argv[0]);
        return 2;
    }
    CHECK_EQ_INT(pqh_init_with_test_rng(zero_seed), PQH_SUCCESS);
    check_rng();
    compute_all();
    printf("%zu entries, each deterministic\n", n_computed);
    if (write_path != NULL) {
        if (pqh_test_quick() || !write_values(write_path)) {
            fprintf(stderr, "%s: not written%s\n", write_path,
                    pqh_test_quick() ? " in quick mode" : "");
            pqh_test_failures++;
        }
    } else if (!pqh_test_quick()) {
        loaded_versions(openssl, liboqs);
        if (!read_values(read_path)) {
            pqh_test_failures++;
        } else if (strcmp(committed_versions[0], openssl) != 0 ||
                   strcmp(committed_versions[1], liboqs) != 0) {
            printf("committed values are for %s, %s; loaded: %s, %s; not compared\n",
                   committed_versions[0], committed_versions[1], openssl, liboqs);
        } else {
            compare();
        }
    }
    PQH_destroy();
    pqh_test_rng_release();
    return TEST_RESULT();
}
