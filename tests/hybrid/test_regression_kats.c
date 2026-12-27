/* SPDX-License-Identifier: Apache-2.0 */

/* Regression known answers (docs/DESIGN.md, sections 10.3 and 15.2).
 *
 * The committed files, tests/kat_regression/kem/<construction>.rsp and sig/<construction>.rsp
 * (the directory is the first argument), hold the outputs themselves, one block per entry:
 *
 *   - KEM algorithm: alg, seed, pk, sk, ct, ss;
 *   - raw-secret KEM algorithm with a key combiner: alg, combiner, ss; its pk, sk and ct are
 *     those of the algorithm's block, since the combiner changes only the shared secret;
 *   - signature algorithm: alg, seed, msg, ctx, pk, sk, sig. msg is a fixed message and ctx a
 *     16-byte context, empty if the algorithm takes no context.
 *
 * For every enabled entry the test checks two things:
 *
 *   1. Compatibility, from the committed values alone: decapsulating the committed ct with the
 *      committed sk gives the committed ss; the committed signature verifies under the committed
 *      pk, and with one bit flipped it does not. This uses no randomness, so it holds whatever
 *      the order in which an implementation draws random bytes.
 *   2. Regression: in deterministic mode (tests/common/test_rng.h), from the committed seed, key
 *      generation, encapsulation and signing give the committed bytes. A difference is reported
 *      by object and first differing byte.
 *
 * An enabled entry missing from the files fails. The values depend only on the algorithms and
 * the DRBG's stream, not on which backend implements a component, so one set of files serves
 * every build.
 *
 * With "--write <file>" the test computes this build's entries instead, each twice (they must
 * agree: deterministic mode leaves no other random source), and writes them to one file, each
 * block preceded by its file ("file = kem/<construction>.rsp"); scripts/update_kats.py merges
 * the builds of every PQ backend and writes the committed files. The seed of an algorithm is
 * SHA-384("pqhybrid regression:" || algorithm), used as the DRBG's 48-byte entropy input; a
 * combined entry uses its algorithm's seed.
 *
 * The first bytes of the DRBG's NIST self-test (the seed of the first entry of every NIST PQC
 * .rsp file) and the routing of each random source are checked first, and after
 * pqh_test_rng_end() that no source is left on the DRBG's stream.
 *
 * With PQH_TEST_QUICK set (Valgrind), only the first algorithm of each construction, and the
 * combiners of the first raw-secret algorithm, are checked. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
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

#define MAX_FILES    64
#define MAX_BLOCKS   256
#define PATH_MAX_LEN 512
#define PK_MAX                                                                                     \
    (PQH_SIG_MAX_LENGTH_PUBLIC_KEY > PQH_KEM_MAX_LENGTH_PUBLIC_KEY                                 \
         ? PQH_SIG_MAX_LENGTH_PUBLIC_KEY                                                           \
         : PQH_KEM_MAX_LENGTH_PUBLIC_KEY)
#define SK_MAX                                                                                     \
    (PQH_SIG_MAX_LENGTH_SECRET_KEY > PQH_KEM_MAX_LENGTH_SECRET_KEY                                 \
         ? PQH_SIG_MAX_LENGTH_SECRET_KEY                                                           \
         : PQH_KEM_MAX_LENGTH_SECRET_KEY)
#define CTX_LEN 16

/* One block of a committed file: pointers into the file's text, NUL-terminated; NULL if absent. */
typedef struct {
    const char *alg, *combiner, *seed, *pk, *sk, *ct, *ss, *msg, *ctx, *sig;
} BLOCK;

/* A committed file, read once. */
typedef struct {
    char path[PATH_MAX_LEN]; /* relative to the directory, e.g. "kem/rfc9954.rsp" */
    char *text;              /* its contents, NULL if it could not be read */
    BLOCK blocks[MAX_BLOCKS];
    size_t n_blocks;
} KAT_FILE;

static const char *kat_dir = NULL;
static KAT_FILE *files[MAX_FILES];
static size_t n_files = 0;
static FILE *out = NULL; /* --write */
static size_t n_checked = 0, n_written = 0;

static const uint8_t msg[] = "pqhybrid regression message";
static const uint8_t ctx16[CTX_LEN] = {0x70, 0x71, 0x68, 0x79, 0x62, 0x72, 0x69, 0x64,
                                       0x2d, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x78, 0x74};

/* outputs computed here, and the committed values decoded */
static uint8_t pk[PK_MAX], sk[SK_MAX], ct[PQH_KEM_MAX_LENGTH_CIPHERTEXT],
    ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET], ss2[PQH_KEM_MAX_LENGTH_SHARED_SECRET],
    sig[PQH_SIG_MAX_LENGTH_SIGNATURE];
static uint8_t c_pk[PK_MAX], c_sk[SK_MAX], c_ct[PQH_KEM_MAX_LENGTH_CIPHERTEXT],
    c_ss[PQH_KEM_MAX_LENGTH_SHARED_SECRET], c_sig[PQH_SIG_MAX_LENGTH_SIGNATURE], c_seed[48],
    c_msg[sizeof(msg)], c_ctx[CTX_LEN];

/**
 * The seed of an algorithm (file comment).
 *
 * @param name algorithm
 * @param[out] seed 48 bytes
 */
static void alg_seed(const char *name, uint8_t seed[48]) {
    char text[160];
    unsigned int len = 0;
    int n = snprintf(text, sizeof(text), "pqhybrid regression:%s", name);

    CHECK(n > 0 && (size_t)n < sizeof(text));
    CHECK(EVP_Digest(text, (size_t)n, seed, &len, EVP_sha384(), NULL) == 1 && len == 48);
}

/**
 * Parses a file's text into blocks, in place: each "key = value" line's value is NUL-terminated
 * where it stands; an empty line ends a block; lines starting with "#" are comments.
 *
 * @param[in,out] f the file, with its text read
 * @return 1 if parsed, 0 for a malformed line, an unknown key or too many blocks (reported).
 */
static int parse_blocks(KAT_FILE *f) {
    BLOCK *b = NULL;
    char *line = f->text;

    while (line != NULL && *line != '\0') {
        char *end = strchr(line, '\n'), *eq;

        if (end != NULL) {
            *end = '\0';
        }
        if (end != NULL && end > line && end[-1] == '\r') {
            end[-1] = '\0';
        }
        if (line[0] == '\0') {
            b = NULL;
        } else if (line[0] != '#') {
            const char **field = NULL;

            eq = strstr(line, " = ");
            if (eq == NULL) {
                eq = strstr(line, " =");
                if (eq == NULL || eq[2] != '\0') {
                    fprintf(stderr, "%s: malformed line: %.60s\n", f->path, line);
                    return 0;
                }
            }
            *eq = '\0';
            if (b == NULL) {
                if (f->n_blocks >= MAX_BLOCKS) {
                    fprintf(stderr, "%s: more than %d blocks\n", f->path, MAX_BLOCKS);
                    return 0;
                }
                b = &f->blocks[f->n_blocks++];
                memset(b, 0, sizeof(*b));
            }
            field = strcmp(line, "alg") == 0        ? &b->alg
                    : strcmp(line, "combiner") == 0 ? &b->combiner
                    : strcmp(line, "seed") == 0     ? &b->seed
                    : strcmp(line, "pk") == 0       ? &b->pk
                    : strcmp(line, "sk") == 0       ? &b->sk
                    : strcmp(line, "ct") == 0       ? &b->ct
                    : strcmp(line, "ss") == 0       ? &b->ss
                    : strcmp(line, "msg") == 0      ? &b->msg
                    : strcmp(line, "ctx") == 0      ? &b->ctx
                    : strcmp(line, "sig") == 0      ? &b->sig
                                                    : NULL;
            if (field == NULL || *field != NULL) {
                fprintf(stderr, "%s: %s key: %s\n", f->path, field == NULL ? "unknown" : "repeated",
                        line);
                return 0;
            }
            *field = eq[1] == '\0' ? eq + 1 : eq + 3;
        }
        line = end != NULL ? end + 1 : NULL;
    }
    for (size_t i = 0; i < f->n_blocks; i++) {
        if (f->blocks[i].alg == NULL) {
            fprintf(stderr, "%s: a block without alg\n", f->path);
            return 0;
        }
    }
    return 1;
}

/**
 * The committed file of a construction, read and parsed on first use.
 *
 * @param kind "kem" or "sig"
 * @param construction the construction
 * @return The file; its text is NULL if it could not be read or parsed (reported once).
 */
static KAT_FILE *kat_file(const char *kind, const char *construction) {
    char rel[PATH_MAX_LEN], full[2 * PATH_MAX_LEN];
    KAT_FILE *f;
    FILE *fp;
    long size;

    snprintf(rel, sizeof(rel), "%s/%s.rsp", kind, construction);
    for (size_t i = 0; i < n_files; i++) {
        if (strcmp(files[i]->path, rel) == 0) {
            return files[i];
        }
    }
    CHECK(n_files < MAX_FILES);
    f = calloc(1, sizeof(*f));
    CHECK(f != NULL);
    if (f == NULL || n_files >= MAX_FILES) {
        free(f);
        exit(1);
    }
    files[n_files++] = f;
    snprintf(f->path, sizeof(f->path), "%s", rel);
    snprintf(full, sizeof(full), "%s/%s", kat_dir, rel);
    fp = fopen(full, "rb");
    if (fp == NULL) {
        fprintf(stderr, "%s: cannot open (run scripts/update_kats.py)\n", full);
        return f;
    }
    if (fseek(fp, 0, SEEK_END) == 0 && (size = ftell(fp)) >= 0 && fseek(fp, 0, SEEK_SET) == 0 &&
        (f->text = malloc((size_t)size + 1)) != NULL &&
        fread(f->text, 1, (size_t)size, fp) == (size_t)size) {
        f->text[size] = '\0';
        if (!parse_blocks(f)) {
            free(f->text);
            f->text = NULL;
        }
    } else {
        fprintf(stderr, "%s: cannot read\n", full);
        free(f->text);
        f->text = NULL;
    }
    fclose(fp);
    return f;
}

/**
 * The committed block of an entry.
 *
 * @param f the construction's file
 * @param name algorithm
 * @param combiner key combiner, or NULL for the algorithm's own block
 * @return The block, or NULL if the file has none.
 */
static const BLOCK *find_block(const KAT_FILE *f, const char *name, const char *combiner) {
    for (size_t i = 0; f->text != NULL && i < f->n_blocks; i++) {
        const BLOCK *b = &f->blocks[i];
        if (strcmp(b->alg, name) == 0 &&
            (combiner == NULL ? b->combiner == NULL
                              : b->combiner != NULL && strcmp(b->combiner, combiner) == 0)) {
            return b;
        }
    }
    return NULL;
}

/**
 * Decodes a committed value of a known length.
 *
 * @param entry the entry, for the report
 * @param key the value's key, for the report
 * @param hex the value, or NULL if the block lacks it
 * @param[out] dst decoded bytes
 * @param max capacity of dst
 * @param want the length it must have, or (size_t)-1 for any length up to max
 * @param[out] got the decoded length, or NULL
 * @return 1 if present, valid hexadecimal and of the length required; 0 otherwise (reported).
 */
static int decode(const char *entry, const char *key, const char *hex, uint8_t *dst, size_t max,
                  size_t want, size_t *got) {
    size_t n = hex == NULL ? (size_t)-1 : pqh_test_unhex(dst, max, hex);

    if (hex == NULL || n == (size_t)-1 || (want != (size_t)-1 && n != want)) {
        fprintf(stderr, "%s: committed %s %s\n", entry, key,
                hex == NULL ? "missing" : "malformed or of the wrong length");
        pqh_test_failures++;
        return 0;
    }
    if (got != NULL) {
        *got = n;
    }
    return 1;
}

/**
 * Compares a computed output with the committed one; reports the first differing byte.
 *
 * @param entry the entry, for the report
 * @param key the output's key
 * @param a computed bytes
 * @param a_len their length
 * @param b committed bytes
 * @param b_len their length
 * @return 1 if equal, 0 otherwise.
 */
static int same(const char *entry, const char *key, const uint8_t *a, size_t a_len,
                const uint8_t *b, size_t b_len) {
    size_t i = 0;

    if (a_len == b_len && memcmp(a, b, a_len) == 0) {
        return 1;
    }
    if (a_len != b_len) {
        fprintf(stderr, "%s: %s is %zu bytes, committed %zu\n", entry, key, a_len, b_len);
    } else {
        while (a[i] == b[i]) {
            i++;
        }
        fprintf(stderr, "%s: %s differs from the committed value at byte %zu\n", entry, key, i);
    }
    pqh_test_failures++;
    return 0;
}

/**
 * Writes one value line in the --write output.
 *
 * @param key the value's key
 * @param p the bytes
 * @param len their length
 */
static void write_hex(const char *key, const uint8_t *p, size_t len) {
    fprintf(out, "%s = ", key);
    for (size_t i = 0; i < len; i++) {
        fprintf(out, "%02x", p[i]);
    }
    fputc('\n', out);
}

/**
 * Runs a KEM object from a seed: key generation, encapsulation, decapsulation.
 *
 * @param kem the object
 * @param seed 48 bytes
 * @return 1 if every operation succeeded and decapsulation gave the encapsulated secret.
 */
static int run_kem(const PQH_KEM *kem, const uint8_t seed[48]) {
    pqh_test_drbg_init(seed);
    return PQH_KEM_keypair(kem, pk, sk) == PQH_SUCCESS &&
           PQH_KEM_encaps(kem, ct, ss, pk) == PQH_SUCCESS &&
           PQH_KEM_decaps(kem, ss2, ct, sk) == PQH_SUCCESS &&
           memcmp(ss, ss2, kem->length_shared_secret) == 0;
}

/**
 * Runs a signature object from a seed: key generation, signing, verification.
 *
 * @param s the object
 * @param seed 48 bytes
 * @param ctx_len context length: CTX_LEN or 0
 * @param[out] sig_len the signature's length
 * @return 1 if key generation and signing succeeded and the signature verified.
 */
static int run_sig(const PQH_SIG *s, const uint8_t seed[48], size_t ctx_len, size_t *sig_len) {
    pqh_test_drbg_init(seed);
    return PQH_SIG_keypair(s, pk, sk) == PQH_SUCCESS &&
           PQH_SIG_sign(s, sig, sig_len, msg, sizeof(msg) - 1, ctx16, ctx_len, sk) == PQH_SUCCESS &&
           PQH_SIG_verify(s, msg, sizeof(msg) - 1, sig, *sig_len, ctx16, ctx_len, pk) ==
               PQH_SUCCESS;
}

/**
 * --write: computes a KEM entry twice and writes its block.
 *
 * @param kem the object (with its combiner, if any)
 * @param name algorithm
 * @param combiner key combiner, or NULL
 */
static void write_kem(const PQH_KEM *kem, const char *name, const char *combiner) {
    static uint8_t
        first[PK_MAX + SK_MAX + PQH_KEM_MAX_LENGTH_CIPHERTEXT + PQH_KEM_MAX_LENGTH_SHARED_SECRET];
    const size_t lpk = kem->length_public_key, lsk = kem->length_secret_key,
                 lct = kem->length_ciphertext, lss = kem->length_shared_secret;
    uint8_t seed[48];
    int ok;

    alg_seed(name, seed);
    ok = run_kem(kem, seed);
    memcpy(first, pk, lpk);
    memcpy(first + lpk, sk, lsk);
    memcpy(first + lpk + lsk, ct, lct);
    memcpy(first + lpk + lsk + lct, ss, lss);
    ok = ok && run_kem(kem, seed);
    if (!ok || memcmp(first, pk, lpk) != 0 || memcmp(first + lpk, sk, lsk) != 0 ||
        memcmp(first + lpk + lsk, ct, lct) != 0 || memcmp(first + lpk + lsk + lct, ss, lss) != 0) {
        fprintf(stderr, "%s %s: %s\n", name, combiner != NULL ? combiner : "",
                ok ? "not deterministic" : "an operation failed");
        pqh_test_failures++;
        return;
    }
    fprintf(out, "file = kem/%s.rsp\nalg = %s\n", kem->construction, name);
    if (combiner != NULL) {
        fprintf(out, "combiner = %s\n", combiner);
    } else {
        write_hex("seed", seed, sizeof(seed));
        write_hex("pk", pk, lpk);
        write_hex("sk", sk, lsk);
        write_hex("ct", ct, lct);
    }
    write_hex("ss", ss, lss);
    fputc('\n', out);
    n_written++;
}

/**
 * --write: computes a signature entry twice and writes its block.
 *
 * @param s the object
 * @param name algorithm
 */
static void write_sig(const PQH_SIG *s, const char *name) {
    static uint8_t first[PK_MAX + SK_MAX + PQH_SIG_MAX_LENGTH_SIGNATURE];
    const size_t lpk = s->length_public_key, lsk = s->length_secret_key;
    const size_t ctx_len = s->length_ctx_str_max >= CTX_LEN ? CTX_LEN : 0;
    size_t len1 = 0, len2 = 0;
    uint8_t seed[48];
    int ok;

    alg_seed(name, seed);
    ok = run_sig(s, seed, ctx_len, &len1);
    memcpy(first, pk, lpk);
    memcpy(first + lpk, sk, lsk);
    memcpy(first + lpk + lsk, sig, len1);
    ok = ok && run_sig(s, seed, ctx_len, &len2);
    if (!ok || len1 != len2 || memcmp(first, pk, lpk) != 0 || memcmp(first + lpk, sk, lsk) != 0 ||
        memcmp(first + lpk + lsk, sig, len1) != 0) {
        fprintf(stderr, "%s: %s\n", name, ok ? "not deterministic" : "an operation failed");
        pqh_test_failures++;
        return;
    }
    fprintf(out, "file = sig/%s.rsp\nalg = %s\n", s->construction, name);
    write_hex("seed", seed, sizeof(seed));
    write_hex("msg", msg, sizeof(msg) - 1);
    write_hex("ctx", ctx16, ctx_len);
    write_hex("pk", pk, lpk);
    write_hex("sk", sk, lsk);
    write_hex("sig", sig, len1);
    fputc('\n', out);
    n_written++;
}

/**
 * Checks a KEM entry against its committed values: compatibility, then regression (file
 * comment).
 *
 * @param kem the object (with its combiner, if any)
 * @param name algorithm
 * @param combiner key combiner, or NULL
 */
static void check_kem(const PQH_KEM *kem, const char *name, const char *combiner) {
    const size_t lpk = kem->length_public_key, lsk = kem->length_secret_key,
                 lct = kem->length_ciphertext, lss = kem->length_shared_secret;
    const KAT_FILE *f = kat_file("kem", kem->construction);
    const BLOCK *base = find_block(f, name, NULL);
    const BLOCK *b = combiner == NULL ? base : find_block(f, name, combiner);
    char entry[256];

    snprintf(entry, sizeof(entry), "%s%s%s", name, combiner != NULL ? " with " : "",
             combiner != NULL ? combiner : "");
    if (base == NULL || b == NULL) {
        fprintf(stderr, "%s: no committed entry in %s (run scripts/update_kats.py)\n", entry,
                f->path);
        pqh_test_failures++;
        return;
    }
    if (!decode(name, "seed", base->seed, c_seed, sizeof(c_seed), sizeof(c_seed), NULL) ||
        !decode(name, "pk", base->pk, c_pk, sizeof(c_pk), lpk, NULL) ||
        !decode(name, "sk", base->sk, c_sk, sizeof(c_sk), lsk, NULL) ||
        !decode(name, "ct", base->ct, c_ct, sizeof(c_ct), lct, NULL) ||
        !decode(entry, "ss", b->ss, c_ss, sizeof(c_ss), lss, NULL)) {
        return;
    }
    n_checked++;

    /* 1. compatibility: the committed ciphertext decapsulates to the committed secret */
    if (PQH_KEM_decaps(kem, ss2, c_ct, c_sk) != PQH_SUCCESS) {
        fprintf(stderr, "%s: decapsulating the committed ct fails\n", entry);
        pqh_test_failures++;
    } else if (memcmp(ss2, c_ss, lss) != 0) {
        fprintf(stderr, "%s: the committed ct decapsulates to another ss\n", entry);
        pqh_test_failures++;
    }

    /* 2. regression: the committed seed gives the committed outputs */
    if (!run_kem(kem, c_seed)) {
        fprintf(stderr, "%s: an operation failed from the committed seed\n", entry);
        pqh_test_failures++;
        return;
    }
    (void)(same(entry, "pk", pk, lpk, c_pk, lpk) && same(entry, "sk", sk, lsk, c_sk, lsk) &&
           same(entry, "ct", ct, lct, c_ct, lct) && same(entry, "ss", ss, lss, c_ss, lss));
}

/**
 * Checks a signature entry against its committed values: compatibility, then regression (file
 * comment).
 *
 * @param s the object
 * @param name algorithm
 */
static void check_sig(const PQH_SIG *s, const char *name) {
    const size_t lpk = s->length_public_key, lsk = s->length_secret_key;
    const KAT_FILE *f = kat_file("sig", s->construction);
    const BLOCK *b = find_block(f, name, NULL);
    size_t msg_len = 0, ctx_len = 0, c_sig_len = 0, sig_len = 0;

    if (b == NULL) {
        fprintf(stderr, "%s: no committed entry in %s (run scripts/update_kats.py)\n", name,
                f->path);
        pqh_test_failures++;
        return;
    }
    if (!decode(name, "seed", b->seed, c_seed, sizeof(c_seed), sizeof(c_seed), NULL) ||
        !decode(name, "msg", b->msg, c_msg, sizeof(c_msg), (size_t)-1, &msg_len) ||
        !decode(name, "ctx", b->ctx, c_ctx, sizeof(c_ctx), (size_t)-1, &ctx_len) ||
        !decode(name, "pk", b->pk, c_pk, sizeof(c_pk), lpk, NULL) ||
        !decode(name, "sk", b->sk, c_sk, sizeof(c_sk), lsk, NULL) ||
        !decode(name, "sig", b->sig, c_sig, sizeof(c_sig), (size_t)-1, &c_sig_len)) {
        return;
    }
    if (ctx_len != (s->length_ctx_str_max >= CTX_LEN ? CTX_LEN : 0) || c_sig_len == 0 ||
        c_sig_len > s->length_signature) {
        fprintf(stderr, "%s: committed ctx or sig of the wrong length\n", name);
        pqh_test_failures++;
        return;
    }
    n_checked++;

    /* 1. compatibility: the committed signature verifies, and not with one bit flipped */
    if (PQH_SIG_verify(s, c_msg, msg_len, c_sig, c_sig_len, c_ctx, ctx_len, c_pk) != PQH_SUCCESS) {
        fprintf(stderr, "%s: the committed signature does not verify\n", name);
        pqh_test_failures++;
    }
    c_sig[c_sig_len - 1] ^= 0x01;
    if (PQH_SIG_verify(s, c_msg, msg_len, c_sig, c_sig_len, c_ctx, ctx_len, c_pk) == PQH_SUCCESS) {
        fprintf(stderr, "%s: the committed signature verifies with its last bit flipped\n", name);
        pqh_test_failures++;
    }
    c_sig[c_sig_len - 1] ^= 0x01;

    /* 2. regression: the committed seed gives the committed outputs */
    if (msg_len != sizeof(msg) - 1 || memcmp(c_msg, msg, msg_len) != 0 ||
        memcmp(c_ctx, ctx16, ctx_len) != 0) {
        fprintf(stderr, "%s: committed msg or ctx differs from the test's\n", name);
        pqh_test_failures++;
        return;
    }
    if (!run_sig(s, c_seed, ctx_len, &sig_len)) {
        fprintf(stderr, "%s: an operation failed from the committed seed\n", name);
        pqh_test_failures++;
        return;
    }
    (void)(same(name, "pk", pk, lpk, c_pk, lpk) && same(name, "sk", sk, lsk, c_sk, lsk) &&
           same(name, "sig", sig, sig_len, c_sig, c_sig_len));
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
 * Checks, or with --write computes, every entry of this build.
 */
static void run_all(void) {
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        PQH_KEM *kem = PQH_KEM_new(name);

        CHECK(kem != NULL);
        if (kem == NULL) {
            continue;
        }
        if (!quick_skip(kem->construction)) {
            out != NULL ? write_kem(kem, name, NULL) : check_kem(kem, name, NULL);
        }
        for (size_t j = 0; kem->raw_shared_secret && j < PQH_KEM_combiner_count(); j++) {
            const char *combiner = PQH_KEM_combiner_identifier(j);
            PQH_KEM *combined = PQH_KEM_new_with_combiner(name, combiner, NULL, 0);

            CHECK(combined != NULL);
            if (combined != NULL && !quick_skip(combiner)) {
                out != NULL ? write_kem(combined, name, combiner)
                            : check_kem(combined, name, combiner);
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
            out != NULL ? write_sig(s, name) : check_sig(s, name);
        }
        PQH_SIG_free(s);
    }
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

/**
 * After pqh_test_rng_end(): a new PQH_init() has none of the sources on the DRBG's stream, and a
 * second deterministic run starts from its seed again.
 */
static void check_lifted(void) {
    uint8_t entropy[48] = {0}, stream[48], got[48];

    pqh_test_drbg_init(entropy);
    CHECK(pqh_test_drbg_bytes(stream, sizeof(stream)));
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    pqh_test_drbg_init(entropy);
    CHECK_EQ_INT(pqh_randombytes(got, sizeof(got)), PQH_SUCCESS);
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
    pqh_test_drbg_init(entropy);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    pqh_test_drbg_init(entropy);
    OQS_randombytes(got, sizeof(got));
    CHECK(memcmp(got, stream, sizeof(got)) != 0);
#endif
    PQH_destroy();

    /* begin and end again: the stream restarts from the seed */
    CHECK_EQ_INT(pqh_test_rng_begin(entropy), PQH_SUCCESS);
    CHECK(RAND_priv_bytes_ex(pqh_openssl_libctx(), got, sizeof(got), 0) == 1);
    CHECK(memcmp(got, stream, sizeof(got)) == 0);
    pqh_test_rng_end();
}

int main(int argc, char **argv) {
    static const uint8_t zero_seed[48] = {0};
    const char *write_path = NULL;

    if (argc == 3 && strcmp(argv[1], "--write") == 0) {
        write_path = argv[2];
    } else if (argc == 2) {
        kat_dir = argv[1];
    } else {
        fprintf(stderr, "usage: %s <directory of committed files> | --write <file>\n", argv[0]);
        return 2;
    }
    if (write_path != NULL) {
        if (pqh_test_quick()) {
            fprintf(stderr, "%s: not written in quick mode\n", write_path);
            return 1;
        }
        out = fopen(write_path, "w");
        if (out == NULL) {
            fprintf(stderr, "%s: cannot write\n", write_path);
            return 1;
        }
    }
    if (pqh_test_rng_begin(zero_seed) != PQH_SUCCESS) {
        fprintf(stderr, "deterministic mode could not start\n");
        return 1;
    }
    check_rng();
    run_all();
    pqh_test_rng_end();
    check_lifted();
    if (out != NULL) {
        if (fclose(out) != 0) {
            fprintf(stderr, "%s: write failed\n", write_path);
            pqh_test_failures++;
        }
        printf("%s: %zu entries\n", write_path, n_written);
    } else {
        printf("%zu entries checked against the committed values\n", n_checked);
    }
    for (size_t i = 0; i < n_files; i++) {
        free(files[i]->text);
        free(files[i]);
    }
    return TEST_RESULT();
}
