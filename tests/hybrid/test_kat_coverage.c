/* SPDX-License-Identifier: Apache-2.0 */

/* Every enabled algorithm has a known answer with randomness (docs/DESIGN.md, section 15.2): for
 * every enabled KEM and signature algorithm, some file in tests/vectors/kem/<construction>/ or
 * sig/<construction>/ (the directory tests/vectors is the argument) names it and has a record
 * with keygen_rand, which tests/hybrid/test_kem_vectors.c or test_sig_vectors.c replays; and for
 * every raw-secret KEM algorithm, a record for each key combiner. The records come from the
 * algorithm's specification where it gives the randomness, and from pqhybrid otherwise
 * (scripts/update_kats.py). An algorithm without one fails, naming what is missing. */

#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/rsp.h"
#include "../common/test.h"

#define MAX_COVERED 2048
#define NAME_LEN    160
#define KEY_LEN     (2 * NAME_LEN + 2)

/* What the files cover: an algorithm, a tab and a combiner ("" for none). */
static char covered[MAX_COVERED][KEY_LEN];
static size_t n_covered = 0;

/**
 * Records that an algorithm (with a combiner) has a record with randomness.
 *
 * @param name the algorithm
 * @param combiner the combiner, or "" for none
 */
static void cover(const char *name, const char *combiner) {
    CHECK(n_covered < MAX_COVERED);
    if (n_covered < MAX_COVERED) {
        int n = snprintf(covered[n_covered++], KEY_LEN, "%s\t%s", name, combiner);
        CHECK(n > 0 && n < KEY_LEN);
    }
}

/**
 * Whether an algorithm (with a combiner) has a record with randomness.
 *
 * @param name the algorithm
 * @param combiner the combiner, or "" for none
 * @return 1 if covered, 0 otherwise.
 */
static int is_covered(const char *name, const char *combiner) {
    char key[KEY_LEN];
    int n = snprintf(key, sizeof(key), "%s\t%s", name, combiner);

    CHECK(n > 0 && n < KEY_LEN);
    for (size_t i = 0; i < n_covered; i++) {
        if (strcmp(covered[i], key) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * Reads one file: its algorithm, and which of its records have randomness or a combiner.
 *
 * @param path the file
 */
static void read_file(const char *path) {
    PQH_RSP r;
    char name[NAME_LEN];
    int with_rand = 0;

    if (!pqh_rsp_open(&r, path)) {
        fprintf(stderr, "%s: cannot read\n", path);
        pqh_test_failures++;
        return;
    }
    if (pqh_rsp_next(&r) <= 0 || pqh_rsp_get(&r, "algorithm") == NULL) {
        fprintf(stderr, "%s: missing algorithm record\n", path);
        pqh_test_failures++;
        pqh_rsp_close(&r);
        return;
    }
    snprintf(name, sizeof(name), "%s", pqh_rsp_get(&r, "algorithm"));
    while (pqh_rsp_next(&r) > 0) {
        if (pqh_rsp_get(&r, "keygen_rand") != NULL) {
            with_rand = 1;
        }
        /* a combiner record replays the file's first record */
        if (pqh_rsp_get(&r, "combiner") != NULL && with_rand) {
            cover(name, pqh_rsp_get(&r, "combiner"));
        }
    }
    if (with_rand) {
        cover(name, "");
    }
    pqh_rsp_close(&r);
}

/**
 * Reads every .rsp file of tests/vectors/<kind>/<construction>/.
 *
 * @param root the tests/vectors directory
 * @param kind "kem" or "sig"
 */
static void read_kind(const char *root, const char *kind) {
    char dir[1024];
    DIR *d;
    struct dirent *c;

    snprintf(dir, sizeof(dir), "%s/%s", root, kind);
    d = opendir(dir);
    if (d == NULL) {
        fprintf(stderr, "%s: cannot open\n", dir);
        pqh_test_failures++;
        return;
    }
    while ((c = readdir(d)) != NULL) {
        char sub[1280];
        DIR *s;
        struct dirent *f;

        if (c->d_name[0] == '.') {
            continue;
        }
        snprintf(sub, sizeof(sub), "%s/%s", dir, c->d_name);
        if ((s = opendir(sub)) == NULL) {
            continue;
        }
        while ((f = readdir(s)) != NULL) {
            size_t len = strlen(f->d_name);
            char path[1536];

            if (len > 4 && strcmp(f->d_name + len - 4, ".rsp") == 0) {
                snprintf(path, sizeof(path), "%s/%s", sub, f->d_name);
                read_file(path);
            }
        }
        closedir(s);
    }
    closedir(d);
}

/**
 * Reports an algorithm (with a combiner) that no record with randomness covers.
 *
 * @param name the algorithm
 * @param combiner the combiner, or "" for none
 */
static void require(const char *name, const char *combiner) {
    if (!is_covered(name, combiner)) {
        fprintf(stderr, "%s%s%s: no known answer with randomness (run scripts/update_kats.py)\n",
                name, combiner[0] != '\0' ? " with " : "", combiner);
        pqh_test_failures++;
    }
}

int main(int argc, char **argv) {
    size_t n = 0;

    if (argc != 2) {
        fprintf(stderr, "usage: test_kat_coverage <tests/vectors>\n");
        return 2;
    }
    read_kind(argv[1], "kem");
    read_kind(argv[1], "sig");
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        const char *name = PQH_KEM_alg_identifier(i);
        PQH_KEM *kem = PQH_KEM_new(name);

        require(name, "");
        n++;
        for (size_t j = 0; kem != NULL && kem->raw_shared_secret && j < PQH_KEM_combiner_count();
             j++) {
            require(name, PQH_KEM_combiner_identifier(j));
            n++;
        }
        PQH_KEM_free(kem);
    }
    for (size_t i = 0; i < PQH_SIG_alg_count(); i++) {
        require(PQH_SIG_alg_identifier(i), "");
        n++;
    }
    printf("%zu entries of this build, each with a known answer with randomness\n", n);
    PQH_destroy();
    return TEST_RESULT();
}
