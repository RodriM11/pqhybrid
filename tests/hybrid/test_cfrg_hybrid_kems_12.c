/* SPDX-License-Identifier: Apache-2.0 */

/* The cfrg_hybrid_kems_12 construction (docs/constructions/kem/cfrg_hybrid_kems_12.md), beyond
 * what test_kem_algs and test_kem_vectors check:
 *
 *   - RandomScalar against the known answers of scripts/vectors/cfrg_hybrid_kems_12.py
 *     (SHAKE256 with hashlib, public keys with pyca/cryptography);
 *   - the selection of RandomScalar with a crafted block source: ECDH skips 0, n and blocks
 *     above n and takes the first block in [1, n - 1]; 256 blocks out of range are an error
 *     with the private key cleansed; XDH takes the first block; other components are refused;
 *   - every algorithm of the construction in the build (HQC included, which has no
 *     independent implementation to compute vectors with), through the public API: the secret
 *     key holds the component keys of the public key (seed format: expanded here from the seed
 *     with SHAKE256 and the components' own derivations; alternative format: dk_PQ || ek_PQ ||
 *     dk_T || ek_T), and the shared secret is SHA3-256 over the inputs of its combiner, computed
 *     here from the components' own decapsulations of the ciphertext;
 *   - the group keys drawn at random, the expanded format's dk_T and encapsulation's ephemeral
 *     sk_E, are RandomScalar over random bytes (prepareEncapsG): with the randomness source
 *     fixed to a constant, ct_T and dk_T are those RandomScalar gives for that seed;
 *   - derive_key_pair refused for the alternative format.
 *
 * Usage: test_cfrg_hybrid_kems_12 [random_scalar.rsp]; without an argument it reads the file named
 * at build time (PQH_RANDOM_SCALAR_VECTORS, tests/vectors/random_scalar/random_scalar.rsp). */

#include <stdio.h>
#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/rsp.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/rand/rand.h"
#include "common/components/ec_scalar.h"
#include "common/symmetric/digest/sha3.h"
#include "kem/cfrg_hybrid_kems_12/cfrg_hybrid_kems_12.h"
#include "kem/cfrg_hybrid_kems_12/random_scalar.h"

#define MAX 16384

/* An algorithm of the construction, as in algorithms.yml. */
typedef struct {
    const char *name;
    PQH_KEM_COMP_ID pq, classical;
    int c2pri;    /* C2PRI combiner (CG), else universal (UG) */
    int expanded; /* alternative key format, else seed */
} ALG;

static const ALG algs[] = {
    {"MLKEM768-X25519-UG", PQH_COMP_ML_KEM_768, PQH_COMP_X25519, 0, 0},
    {"MLKEM768-X25519-CG", PQH_COMP_ML_KEM_768, PQH_COMP_X25519, 1, 0},
    {"MLKEM768-P256-UG", PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256, 0, 0},
    {"MLKEM768-P256-CG", PQH_COMP_ML_KEM_768, PQH_COMP_ECDH_P256, 1, 0},
    {"HQC3-X25519-UG", PQH_COMP_HQC_3, PQH_COMP_X25519, 0, 1},
    {"HQC3-X25519-CG", PQH_COMP_HQC_3, PQH_COMP_X25519, 1, 1},
    {"HQC3-P256-UG", PQH_COMP_HQC_3, PQH_COMP_ECDH_P256, 0, 1},
    {"HQC3-P256-CG", PQH_COMP_HQC_3, PQH_COMP_ECDH_P256, 1, 1},
    {"MLKEM1024-X448-UG", PQH_COMP_ML_KEM_1024, PQH_COMP_X448, 0, 0},
    {"MLKEM1024-X448-CG", PQH_COMP_ML_KEM_1024, PQH_COMP_X448, 1, 0},
    {"MLKEM1024-P384-UG", PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384, 0, 0},
    {"MLKEM1024-P384-CG", PQH_COMP_ML_KEM_1024, PQH_COMP_ECDH_P384, 1, 0},
    {"HQC5-X448-UG", PQH_COMP_HQC_5, PQH_COMP_X448, 0, 1},
    {"HQC5-X448-CG", PQH_COMP_HQC_5, PQH_COMP_X448, 1, 1},
    {"HQC5-P384-UG", PQH_COMP_HQC_5, PQH_COMP_ECDH_P384, 0, 1},
    {"HQC5-P384-CG", PQH_COMP_HQC_5, PQH_COMP_ECDH_P384, 1, 1},
};

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[64], ss2[64], buf[MAX], buf2[MAX];

/**
 * Finds a classical component by name.
 *
 * @param name component name, as in components.def ("X25519", "ECDH-P256", ...)
 * @return The identifier, or PQH_KEM_COMP__COUNT if no component has that name.
 */
static PQH_KEM_COMP_ID comp_by_name(const char *name) {
    for (int i = 0; i < PQH_KEM_COMP__COUNT; i++) {
        if (strcmp(pqh_kem_comp_meta((PQH_KEM_COMP_ID)i)->name, name) == 0) {
            return (PQH_KEM_COMP_ID)i;
        }
    }
    return PQH_KEM_COMP__COUNT;
}

/**
 * Decodes a hex field of the current record.
 *
 * @param r reader positioned on a record
 * @param key field name
 * @param[out] out decoded bytes, at most MAX
 * @return The number of bytes, or (size_t)-1 if the field is missing or not hex.
 */
static size_t field(const PQH_RSP *r, const char *key, uint8_t *out) {
    const char *v = pqh_rsp_get(r, key);
    return v != NULL ? pqh_test_unhex(out, MAX, v) : (size_t)-1;
}

/**
 * Checks RandomScalar against the known answers of a vector file.
 *
 * @param path the random_scalar.rsp file
 */
static void test_vectors(const char *path) {
    PQH_RSP r;
    uint8_t seed[MAX], want_sk[MAX], want_pk[MAX];
    int n = 0;

    if (!pqh_rsp_open(&r, path)) {
        fprintf(stderr, "cannot read %s\n", path);
        pqh_test_failures++;
        return;
    }
    while (pqh_rsp_next(&r)) {
        const char *name = pqh_rsp_get(&r, "component");
        PQH_KEM_COMP_ID id = name != NULL ? comp_by_name(name) : PQH_KEM_COMP__COUNT;

        CHECK(id != PQH_KEM_COMP__COUNT);
        if (id == PQH_KEM_COMP__COUNT || !pqh_comp_kem_available(id)) {
            continue;
        }
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
        CHECK(field(&r, "seed", seed) == PQH_RANDOM_SCALAR_SEED_LEN);
        CHECK(field(&r, "sk", want_sk) == m->sk_len);
        CHECK(field(&r, "pk", want_pk) == m->pk_len);
        CHECK_EQ_INT(pqh_random_scalar(id, seed, sk, pk), PQH_SUCCESS);
        CHECK(memcmp(sk, want_sk, m->sk_len) == 0);
        CHECK(memcmp(pk, want_pk, m->pk_len) == 0);
        n++;
    }
    pqh_rsp_close(&r);
    printf("RandomScalar: %d vectors\n", n);
    CHECK(n > 0);
}

/* Crafted block source: hands out blocks[0], blocks[1], ... and the last one after that. */
typedef struct {
    const uint8_t *blocks[4];
    int count; /* number of entries in blocks */
    int calls; /* number of blocks handed out */
} CRAFTED;

/**
 * Block source for pqh_random_scalar_select handing out crafted blocks.
 *
 * @param state the CRAFTED source
 * @param[out] out the next block
 * @param len block length in bytes
 * @return PQH_SUCCESS.
 */
static PQH_STATUS crafted_source(void *state, uint8_t *out, size_t len) {
    CRAFTED *c = state;
    int i = c->calls < c->count ? c->calls : c->count - 1;

    memcpy(out, c->blocks[i], len);
    c->calls++;
    return PQH_SUCCESS;
}

/**
 * Checks the selection of RandomScalar for one ECDH component.
 *
 * @param id ECDH-P256 or ECDH-P384
 * @param order the group order, big-endian, the component's sk_len bytes
 */
static void test_select_ecdh(PQH_KEM_COMP_ID id, const uint8_t *order) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);
    uint8_t zero[48] = {0}, ones[48], n_minus_1[48], n_plus_1[48], want_pk[97];
    CRAFTED c;

    if (!pqh_comp_kem_available(id)) {
        return;
    }
    memset(ones, 0xff, sizeof(ones));
    memcpy(n_minus_1, order, m->sk_len);
    n_minus_1[m->sk_len - 1]--; /* n is odd: no borrow */
    memcpy(n_plus_1, order, m->sk_len);
    n_plus_1[m->sk_len - 1]++; /* the last byte of n is not 0xff for P-256 or P-384 */
    CHECK(order[m->sk_len - 1] != 0xff);

    /* 0, n, n + 1, then n - 1: the fourth block is taken. */
    c = (CRAFTED){{zero, order, n_plus_1, n_minus_1}, 4, 0};
    CHECK_EQ_INT(pqh_random_scalar_select(id, crafted_source, &c, sk, pk), PQH_SUCCESS);
    CHECK_EQ_INT(c.calls, 4);
    CHECK(memcmp(sk, n_minus_1, m->sk_len) == 0);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(id, want_pk, n_minus_1), PQH_SUCCESS);
    CHECK(memcmp(pk, want_pk, m->pk_len) == 0);

    /* 2^(8 Nsk) - 1, then 1: the second block is taken. */
    zero[m->sk_len - 1] = 1;
    c = (CRAFTED){{ones, zero}, 2, 0};
    CHECK_EQ_INT(pqh_random_scalar_select(id, crafted_source, &c, sk, pk), PQH_SUCCESS);
    CHECK_EQ_INT(c.calls, 2);
    CHECK(memcmp(sk, zero, m->sk_len) == 0);

    /* Only blocks out of range: an error after PQH_RANDOM_SCALAR_MAX_BLOCKS, sk cleansed. */
    c = (CRAFTED){{order}, 1, 0};
    memset(sk, 0xa5, m->sk_len);
    CHECK_EQ_INT(pqh_random_scalar_select(id, crafted_source, &c, sk, pk), PQH_ERROR);
    CHECK_EQ_INT(c.calls, PQH_RANDOM_SCALAR_MAX_BLOCKS);
    CHECK(pqh_all_zero(sk, m->sk_len));
}

/** Checks the selection of RandomScalar for XDH and for components it is not defined for. */
static void test_select_other(void) {
    static const PQH_KEM_COMP_ID xdh[] = {PQH_COMP_X25519, PQH_COMP_X448};
    uint8_t block[56], seed[PQH_RANDOM_SCALAR_SEED_LEN] = {0};
    CRAFTED c;

    memset(block, 0xff, sizeof(block));
    for (size_t i = 0; i < sizeof(xdh) / sizeof(xdh[0]); i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(xdh[i]);

        if (!pqh_comp_kem_available(xdh[i])) {
            continue;
        }
        c = (CRAFTED){{block}, 1, 0};
        CHECK_EQ_INT(pqh_random_scalar_select(xdh[i], crafted_source, &c, sk, pk), PQH_SUCCESS);
        CHECK_EQ_INT(c.calls, 1);
        CHECK(memcmp(sk, block, m->sk_len) == 0);
    }
    c = (CRAFTED){{block}, 1, 0};
    CHECK_EQ_INT(pqh_random_scalar_select(PQH_COMP_ML_KEM_768, crafted_source, &c, sk, pk),
                 PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(c.calls, 0);
    CHECK_EQ_INT(pqh_random_scalar(PQH_COMP_ML_KEM_768, seed, sk, pk), PQH_ERR_UNSUPPORTED);
}

/* Byte the constant randomness source returns. */
#define CONSTANT_BYTE 0x42

/**
 * Randomness source returning CONSTANT_BYTE only, routed in with pqh_rand_set_test_override().
 *
 * @param[out] out output
 * @param len number of bytes
 * @return PQH_SUCCESS.
 */
static PQH_STATUS constant_source(uint8_t *out, size_t len) {
    memset(out, CONSTANT_BYTE, len);
    return PQH_SUCCESS;
}

/**
 * Checks that the group keys an algorithm draws at random are RandomScalar over random bytes.
 *
 * @param a the algorithm
 * @param kem its object
 */
static void test_random_group_keys(const ALG *a, const PQH_KEM *kem) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(a->pq), *t = pqh_kem_comp_meta(a->classical);
    uint8_t seed[PQH_RANDOM_SCALAR_SEED_LEN], want_sk[64], want_pk[128];

    memset(seed, CONSTANT_BYTE, sizeof(seed));
    CHECK_EQ_INT(pqh_random_scalar(a->classical, seed, want_sk, want_pk), PQH_SUCCESS);
    pqh_rand_set_test_override(constant_source);
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    pqh_rand_set_test_override(NULL);
    CHECK(memcmp(ct + m->ct_len, want_pk, t->ct_len) == 0);
    if (a->expanded) {
        CHECK(memcmp(sk + m->sk_len + m->pk_len, want_sk, t->sk_len) == 0);
    }
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, 32) == 0);
}

/**
 * Recovers the component key pairs held by a secret key.
 *
 * @param a the algorithm
 * @param key the secret key
 * @param[out] dk_pq PQ decapsulation key
 * @param[out] ek_pq PQ encapsulation key
 * @param[out] dk_t classical private key
 * @param[out] ek_t classical public key
 * @return 1 on success, 0 if a derivation fails.
 */
static int component_keys(const ALG *a, const uint8_t *key, uint8_t *dk_pq, uint8_t *ek_pq,
                          uint8_t *dk_t, uint8_t *ek_t) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(a->pq), *t = pqh_kem_comp_meta(a->classical);
    uint8_t prg[64 + PQH_RANDOM_SCALAR_SEED_LEN];

    if (a->expanded) {
        memcpy(dk_pq, key, m->sk_len);
        memcpy(ek_pq, key + m->sk_len, m->pk_len);
        memcpy(dk_t, key + m->sk_len + m->pk_len, t->sk_len);
        memcpy(ek_t, key + m->sk_len + m->pk_len + t->sk_len, t->pk_len);
        return 1;
    }
    return pqh_shake256(prg, sizeof(prg), key, 64) == PQH_SUCCESS &&
           pqh_comp_kem_keypair_from_seed(a->pq, ek_pq, dk_pq, prg) == PQH_SUCCESS &&
           pqh_random_scalar(a->classical, prg + 64, dk_t, ek_t) == PQH_SUCCESS;
}

/**
 * Checks one algorithm through the public API against its definition.
 *
 * @param a the algorithm
 */
static void test_alg(const ALG *a) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(a->pq), *t = pqh_kem_comp_meta(a->classical);
    PQH_KEM *kem = PQH_KEM_new(a->name);
    uint8_t dk_pq[8192], ek_pq[8192], dk_t[64], ek_t[128], ss_pq[64], ss_t[64], label[64];
    size_t label_len =
        (size_t)snprintf((char *)label, sizeof(label), "pqhybrid:cfrg-hybrid-kems-12:%s", a->name);
    pqh_sha3_ctx ctx;
    PQH_CFRG_HYBRID_KEMS_12_PARAMS params = {
        a->pq,
        a->classical,
        label,
        label_len,
        a->c2pri ? PQH_CFRG_HYBRID_KEMS_12_COMBINER_C2PRI
                 : PQH_CFRG_HYBRID_KEMS_12_COMBINER_UNIVERSAL,
        a->expanded ? PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_EXPANDED
                    : PQH_CFRG_HYBRID_KEMS_12_KEY_FORMAT_SEED,
    };

    if (kem == NULL) {
        printf("%s not in this build: skipped\n", a->name);
        return;
    }
    CHECK(kem->length_secret_key ==
          (a->expanded ? m->sk_len + m->pk_len + t->sk_len + t->pk_len : 64));
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK(component_keys(a, sk, dk_pq, ek_pq, dk_t, ek_t));

    /* The public key is ek_PQ || ek_T of the keys the secret key holds. */
    CHECK(kem->length_public_key == m->pk_len + t->pk_len);
    CHECK(memcmp(pk, ek_pq, m->pk_len) == 0);
    CHECK(memcmp(pk + m->pk_len, ek_t, t->pk_len) == 0);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(a->classical, buf, dk_t), PQH_SUCCESS);
    CHECK(memcmp(buf, ek_t, t->pk_len) == 0);

    /* The shared secret is the combiner over the components' own decapsulations. */
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    CHECK(kem->length_ciphertext == m->ct_len + t->ct_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(a->pq, ss_pq, ct, dk_pq), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_decaps(a->classical, ss_t, ct + m->ct_len, dk_t), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_256_init(&ctx), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_update(&ctx, ss_pq, m->ss_len), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_update(&ctx, ss_t, t->ss_len), PQH_SUCCESS);
    if (!a->c2pri) {
        CHECK_EQ_INT(pqh_sha3_update(&ctx, ct, m->ct_len), PQH_SUCCESS);
    }
    CHECK_EQ_INT(pqh_sha3_update(&ctx, ct + m->ct_len, t->ct_len), PQH_SUCCESS);
    if (!a->c2pri) {
        CHECK_EQ_INT(pqh_sha3_update(&ctx, ek_pq, m->pk_len), PQH_SUCCESS);
    }
    CHECK_EQ_INT(pqh_sha3_update(&ctx, ek_t, t->pk_len), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_update(&ctx, label, label_len), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_final(&ctx, ss2), PQH_SUCCESS);
    pqh_sha3_release(&ctx);
    CHECK(kem->length_shared_secret == 32);
    CHECK(memcmp(ss, ss2, 32) == 0);
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, 32) == 0);

    /* derive_key_pair: the public key of the seed, or refused for the alternative format. */
    if (a->expanded) {
        CHECK_EQ_INT(pqh_cfrg_hybrid_kems_12_derive_key_pair(&params, sk, buf2),
                     PQH_ERR_UNSUPPORTED);
    } else {
        CHECK_EQ_INT(pqh_cfrg_hybrid_kems_12_derive_key_pair(&params, sk, buf2), PQH_SUCCESS);
        CHECK(memcmp(buf2, pk, kem->length_public_key) == 0);
    }
    test_random_group_keys(a, kem);
    printf("%s: checked\n", a->name);
    PQH_KEM_free(kem);
}

/* Entry point; see the file's header comment. */
int main(int argc, char **argv) {
    if (argc > 2) {
        fprintf(stderr, "usage: %s [random_scalar.rsp]\n", argv[0]);
        return 2;
    }
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_vectors(argc == 2 ? argv[1] : PQH_RANDOM_SCALAR_VECTORS);
    test_select_ecdh(PQH_COMP_ECDH_P256, pqh_ec_order_p256);
    test_select_ecdh(PQH_COMP_ECDH_P384, pqh_ec_order_p384);
    test_select_other();
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        test_alg(&algs[i]);
    }
    PQH_destroy();
    return TEST_RESULT();
}
