/* SPDX-License-Identifier: Apache-2.0 */

/* The framing of the oqsprovider KEM construction (docs/constructions/kem/oqsprovider.md), and
 * the ECPrivateKey with the public key that both oqsprovider constructions use
 * (src/common/components/ec_scalar.h). For every enabled oqsprovider KEM algorithm:
 *
 *   - the public key is the length field (the classical public key's length) and the
 *     components' public keys in the algorithm's order; the secret key is the length field (the
 *     classical secret key's length) and the components' secret keys in that order, the
 *     classical one an ECPrivateKey with the public key for ECDH, whose scalar and point are the
 *     classical key pair's; each component, run on its parts of the secret key and the
 *     ciphertext, gives its part of the shared secret;
 *   - encapsulation rejects a public key with another length field; decapsulation rejects a
 *     secret key with another length field, another ECPrivateKey framing, or another key pair's
 *     public key inside the ECPrivateKey, and leaves a cleansed secret.
 *
 * The ECPrivateKey framing: encoding and decoding round trip, every framing byte checked, and
 * the encoding is OpenSSL's for a key it generates (tests/vectors/kem/oqsprovider/ hold
 * oqs-provider's, which tests/hybrid/test_kem_vectors.c decapsulates). The tests of the
 * oqsprovider signatures are in tests/hybrid/test_sig_algs.c and test_sig_vectors.c. */

#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/backend/openssl_helpers.h"
#include "common/component_kem/component_kem.h"
#include "common/components/ec_scalar.h"
#include "kem/kem_layout.h"

#define MAX 65536

static uint8_t pk[MAX], sk[MAX], ct[MAX], ss[256], ss2[256], part[256], raw[64], point[128];

/**
 * A 4-byte big-endian length field.
 *
 * @param p the field
 * @return Its value.
 */
static size_t be32(const uint8_t *p) {
    return (size_t)p[0] << 24 | (size_t)p[1] << 16 | (size_t)p[2] << 8 | (size_t)p[3];
}

/**
 * The ECPrivateKey curve of a classical KEM component.
 *
 * @param id the component
 * @param[out] curve its curve, for ECDH
 * @return 1 for ECDH P-256/P-384, 0 otherwise.
 */
static int ec_curve(PQH_KEM_COMP_ID id, PQH_EC_CURVE *curve) {
    *curve = id == PQH_COMP_ECDH_P384 ? PQH_EC_P384 : PQH_EC_P256;
    return id == PQH_COMP_ECDH_P256 || id == PQH_COMP_ECDH_P384;
}

/**
 * The components of an oqsprovider KEM algorithm, read from its byte layout.
 *
 * @param name the algorithm
 * @param[out] ids the components, in the algorithm's order
 * @return 1 if the layout has the length field and two components, 0 otherwise.
 */
static int components(const char *name, PQH_KEM_COMP_ID ids[2]) {
    PQH_KEM_LAYOUT layout;

    if (pqh_kem_layout(name, PQH_KEM_VALUE_CT, &layout) != PQH_SUCCESS || layout.count != 2) {
        return 0;
    }
    ids[0] = (PQH_KEM_COMP_ID)layout.part[0].component;
    ids[1] = (PQH_KEM_COMP_ID)layout.part[1].component;
    return 1;
}

/**
 * Checks the framing of one oqsprovider KEM algorithm.
 *
 * @param kem the algorithm
 */
static void test_kem(const PQH_KEM *kem) {
    PQH_KEM_COMP_ID ids[2], classical;
    const PQH_KEM_COMP_META *m[2], *t;
    size_t o_pk = 4, o_sk = 4, o_ct = 0, o_ss = 0, sk_len[2];
    PQH_EC_CURVE curve;
    int ec, ci;

    CHECK(components(kem->method_name, ids));
    if (!components(kem->method_name, ids)) {
        return;
    }
    m[0] = pqh_kem_comp_meta(ids[0]);
    m[1] = pqh_kem_comp_meta(ids[1]);
    ci = m[0]->role == PQH_ROLE_CLASSICAL ? 0 : 1;
    classical = ids[ci];
    t = m[ci];
    ec = ec_curve(classical, &curve);
    for (int i = 0; i < 2; i++) {
        sk_len[i] = i == ci && ec ? pqh_ec_private_key_with_pk_len(curve) : m[i]->sk_len;
    }
    CHECK(kem->length_public_key == 4 + m[0]->pk_len + m[1]->pk_len);
    CHECK(kem->length_secret_key == 4 + sk_len[0] + sk_len[1]);

    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    CHECK(be32(pk) == t->pk_len);
    CHECK(be32(sk) == sk_len[ci]);

    /* each component on its parts */
    for (int i = 0; i < 2; i++) {
        const uint8_t *k = sk + o_sk;

        if (i == ci && ec) {
            CHECK_EQ_INT(pqh_ec_private_key_with_pk_decode(curve, raw, point, k), PQH_SUCCESS);
            CHECK(memcmp(point, pk + o_pk, t->pk_len) == 0); /* the key pair's public key */
            k = raw;
        }
        CHECK_EQ_INT(pqh_comp_kem_decaps(ids[i], part, ct + o_ct, k), PQH_SUCCESS);
        CHECK(memcmp(part, ss + o_ss, m[i]->ss_len) == 0);
        o_pk += m[i]->pk_len;
        o_sk += sk_len[i];
        o_ct += m[i]->ct_len;
        o_ss += m[i]->ss_len;
    }
    CHECK(o_pk == kem->length_public_key && o_sk == kem->length_secret_key &&
          o_ct == kem->length_ciphertext && o_ss == kem->length_shared_secret);

    /* the length fields */
    pk[3] ^= 0x01;
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss2, pk), PQH_ERROR);
    CHECK(pqh_all_zero(ss2, kem->length_shared_secret));
    pk[3] ^= 0x01;
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_SUCCESS);
    sk[0] ^= 0x80;
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_ERROR);
    CHECK(pqh_all_zero(ss2, kem->length_shared_secret));
    sk[0] ^= 0x80;

    /* the ECPrivateKey: its first framing byte, and another key pair's public key inside it */
    if (ec) {
        size_t at = 4 + (ci == 0 ? 0 : sk_len[0]);

        sk[at] ^= 0x01;
        CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_ERROR);
        CHECK(pqh_all_zero(ss2, kem->length_shared_secret));
        sk[at] ^= 0x01;
        CHECK_EQ_INT(pqh_comp_kem_keypair(classical, point, raw), PQH_SUCCESS);
        memcpy(part, sk + at + sk_len[ci] - t->pk_len, t->pk_len);
        memcpy(sk + at + sk_len[ci] - t->pk_len, point, t->pk_len);
        CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_ERROR);
        CHECK(pqh_all_zero(ss2, kem->length_shared_secret));
        memcpy(sk + at + sk_len[ci] - t->pk_len, part, t->pk_len);
    }
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss2, ct, sk), PQH_SUCCESS);
    CHECK(memcmp(ss, ss2, kem->length_shared_secret) == 0);
    printf("%s: ok\n", kem->method_name);
}

/**
 * The ECPrivateKey with the public key: round trip, each framing byte checked, and the bytes
 * OpenSSL's i2d_PrivateKey() writes for a key it generates.
 *
 * @param curve the curve
 * @param group OpenSSL's name of the curve
 * @param id an ECDH component of the curve, to compute the point
 */
static void test_framing(PQH_EC_CURVE curve, const char *group, PQH_KEM_COMP_ID id) {
    const size_t len = pqh_ec_private_key_with_pk_len(curve);
    const size_t dlen = curve == PQH_EC_P384 ? 48 : 32, plen = 2 * dlen + 1;
    uint8_t d[48], p[97], d2[48], p2[97], der[200], ossl[256];
    EVP_PKEY *key = NULL;
    unsigned char *o = ossl;
    int n;

    CHECK(len == (curve == PQH_EC_P384 ? 167u : 121u));
    CHECK_EQ_INT(pqh_comp_kem_keypair(id, p, d), PQH_SUCCESS);
    pqh_ec_private_key_with_pk_encode(curve, der, d, p);
    CHECK_EQ_INT(pqh_ec_private_key_with_pk_decode(curve, d2, p2, der), PQH_SUCCESS);
    CHECK(memcmp(d, d2, dlen) == 0 && memcmp(p, p2, plen) == 0);
    /* every byte that is not the scalar's or the point's is framing */
    for (size_t i = 0; i < len; i++) {
        const size_t prefix = curve == PQH_EC_P384 ? 8 : 7; /* SEQUENCE, INTEGER, OCTET STRING */
        int framing = !((i >= prefix && i < prefix + dlen) || i >= len - plen);

        der[i] ^= 0x01;
        CHECK_EQ_INT(pqh_ec_private_key_with_pk_decode(curve, d2, p2, der),
                     framing ? PQH_ERROR : PQH_SUCCESS);
        der[i] ^= 0x01;
    }

    /* OpenSSL's encoding of one of its keys: decoded, and encoded again identically */
    key = EVP_PKEY_Q_keygen(pqh_openssl_libctx(), NULL, "EC", group);
    CHECK(key != NULL);
    n = key != NULL ? i2d_PrivateKey(key, &o) : -1;
    CHECK(n == (int)len);
    if (n == (int)len) {
        CHECK_EQ_INT(pqh_ec_private_key_with_pk_decode(curve, d2, p2, ossl), PQH_SUCCESS);
        pqh_ec_private_key_with_pk_encode(curve, der, d2, p2);
        CHECK(memcmp(der, ossl, len) == 0);
        CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(id, p, d2), PQH_SUCCESS);
        CHECK(memcmp(p, p2, plen) == 0);
    }
    EVP_PKEY_free(key);
}

int main(void) {
    size_t n = 0;

    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_framing(PQH_EC_P256, "P-256", PQH_COMP_ECDH_P256);
    test_framing(PQH_EC_P384, "P-384", PQH_COMP_ECDH_P384);
    for (size_t i = 0; i < PQH_KEM_alg_count(); i++) {
        PQH_KEM *kem = PQH_KEM_new(PQH_KEM_alg_identifier(i));

        CHECK(kem != NULL);
        if (kem != NULL && strcmp(kem->construction, "oqsprovider") == 0) {
            test_kem(kem);
            n++;
        }
        PQH_KEM_free(kem);
    }
    printf("%zu oqsprovider KEM algorithms\n", n);
    PQH_destroy();
    return TEST_RESULT();
}
