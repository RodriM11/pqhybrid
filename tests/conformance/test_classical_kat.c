/* SPDX-License-Identifier: Apache-2.0 */

/* Known answers for classical components that the Wycheproof files do not cover in the same
 * way (docs/DESIGN.md, section 15.2): the public key computed from the private key, the
 * key-agreement examples of RFC 7748, also as derandomised encapsulations with the sender's private
 * key as the coins, Ed25519 signatures of RFC 8032 (deterministic), and the
 * encoding and validation rules of section 7.2: small-order XDH points, non-uncompressed or
 * off-curve EC points, and EC private keys outside [1, n-1]. */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"

static uint8_t a[256], b[256], c[256], d[256], e[256], out[256], out2[256];

/**
 * Decodes a hexadecimal vector, recording a test failure for malformed input.
 *
 * @param[out] dst decoded bytes, at most sizeof(a)
 * @param hex NUL-terminated hexadecimal string
 * @return The number of bytes decoded.
 */
static size_t unhex(uint8_t *dst, const char *hex) {
    size_t n = pqh_test_unhex(dst, sizeof(a), hex);
    CHECK(n != (size_t)-1);
    return n;
}

/**
 * Runs the key-agreement example of RFC 7748, section 6, on an XDH component: public keys computed
 * from the private keys, the shared secret from both sides and as a derandomised encapsulation
 * from Alice to Bob, and rejection of the all-zero point.
 * Skipped if the component is not in the build.
 *
 * @param id X25519 or X448
 * @param alice_sk Alice's private key (hex)
 * @param alice_pk Alice's public key (hex)
 * @param bob_sk Bob's private key (hex)
 * @param bob_pk Bob's public key (hex)
 * @param shared the shared secret (hex)
 */
static void xdh_rfc7748(PQH_KEM_COMP_ID id, const char *alice_sk, const char *alice_pk,
                        const char *bob_sk, const char *bob_pk, const char *shared) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);

    if (!pqh_comp_kem_available(id)) {
        return;
    }
    unhex(a, alice_sk);
    unhex(b, alice_pk);
    unhex(c, shared);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(id, out, a), PQH_SUCCESS);
    CHECK(memcmp(out, b, m->pk_len) == 0); /* public key computed from the private key */
    unhex(d, bob_pk);
    CHECK_EQ_INT(pqh_comp_kem_decaps(id, out, d, a), PQH_SUCCESS); /* Alice */
    CHECK(memcmp(out, c, m->ss_len) == 0);
    unhex(d, bob_sk);
    CHECK_EQ_INT(pqh_comp_kem_decaps(id, out, b, d), PQH_SUCCESS); /* Bob */
    CHECK(memcmp(out, c, m->ss_len) == 0);

    /* encapsulation to Bob with Alice's private key as the coins: ct is Alice's public key */
    unhex(d, bob_pk);
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(id, out2, out, d, a), PQH_SUCCESS);
    CHECK(memcmp(out2, b, m->ct_len) == 0);
    CHECK(memcmp(out, c, m->ss_len) == 0);

    /* the all-zero point has small order: the output would be zero, and is rejected */
    memset(d, 0, m->ct_len);
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(id, out, d, a), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    CHECK_EQ_INT(pqh_comp_kem_encaps(id, out2, out, d), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(id, out2, out, d, a), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
}

/* RFC 7748 examples for X25519 and X448. */
static void test_xdh(void) {
    xdh_rfc7748(PQH_COMP_X25519, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    xdh_rfc7748(PQH_COMP_X448,
                "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf5"
                "74a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
                "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bb"
                "c836647241d953d40c5b12da88120d53177f80e532c41fa0",
                "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120"
                "bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
                "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972"
                "fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
                "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56"
                "fd2464c335543936521c24403085d59a449a5037514a879d");

    /* RFC 7748, section 5.2, first X25519 example: scalar and u-coordinate */
    if (pqh_comp_kem_available(PQH_COMP_X25519)) {
        unhex(a, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        unhex(b, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        unhex(c, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        CHECK_EQ_INT(pqh_comp_kem_decaps(PQH_COMP_X25519, out, b, a), PQH_SUCCESS);
        CHECK(memcmp(out, c, 32) == 0);
    }
}

/* RFC 8032, section 7.1, tests 1-3. */
static void test_ed25519(void) {
    static const char *const v[][4] = {
        {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
        {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
         "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
        {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
         "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
    };

    if (!pqh_comp_sig_available(PQH_COMP_ED25519)) {
        return;
    }
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        size_t mlen;
        size_t sig_len = 0;

        unhex(a, v[i][0]);
        unhex(b, v[i][1]);
        mlen = unhex(c, v[i][2]);
        unhex(d, v[i][3]);
        CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(PQH_COMP_ED25519, out, a), PQH_SUCCESS);
        CHECK(memcmp(out, b, 32) == 0);
        CHECK_EQ_INT(pqh_comp_sig_sign(PQH_COMP_ED25519, out, &sig_len, c, mlen, NULL, 0, a),
                     PQH_SUCCESS);
        CHECK_EQ_INT(sig_len, 64);
        CHECK(memcmp(out, d, 64) == 0);
        CHECK_EQ_INT(pqh_comp_sig_verify(PQH_COMP_ED25519, c, mlen, d, 64, NULL, 0, b),
                     PQH_SUCCESS);
    }
}

/* Group orders, big-endian. */
static const char *const order_p256 =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
static const char *const order_p384 =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973";

/**
 * Checks the EC encodings and validation rules of one curve, shared by its ECDH and ECDSA
 * components: uncompressed points, rejection of compressed, infinity and off-curve points,
 * private scalars 0 and n rejected, 1 and n - 1 accepted, the public key of a private scalar
 * (Q = d * G) equal to that of OpenSSL's key generation, the same for ECDH and ECDSA, and
 * derandomised encapsulation with scalar coins (1 gives the generator; 0, n and an off-curve
 * public key are rejected). Skipped if either component is not in the build.
 *
 * @param kem the curve's ECDH component
 * @param sig the curve's ECDSA component
 * @param order the curve's group order n (hex, big-endian)
 */
static void ec_rules(PQH_KEM_COMP_ID kem, PQH_SIG_COMP_ID sig, const char *order) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(kem);
    size_t n_len = m->sk_len, sig_len = 0;
    uint8_t n[48], msg[1] = {0x61};

    if (!pqh_comp_kem_available(kem) || !pqh_comp_sig_available(sig)) {
        return;
    }
    unhex(n, order);
    CHECK_EQ_INT(pqh_comp_kem_keypair(kem, a, b), PQH_SUCCESS);
    CHECK_EQ_INT(a[0], 0x04); /* SEC1 uncompressed */
    CHECK_EQ_INT(pqh_comp_kem_encaps(kem, c, out, a), PQH_SUCCESS);
    CHECK_EQ_INT(c[0], 0x04);

    /* a compressed-point prefix, the point at infinity, and an off-curve point are rejected */
    memcpy(d, c, m->ct_len);
    d[0] = 0x02;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    memset(d, 0, m->ct_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    memcpy(d, c, m->ct_len);
    d[m->ct_len - 1] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    d[0] = 0x02;
    CHECK_EQ_INT(pqh_comp_kem_encaps(kem, e, out, d), PQH_ERROR);

    /* private keys: 0 and n are rejected, n - 1 and 1 are accepted */
    memset(d, 0, n_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, d), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, n), PQH_ERROR);
    memcpy(d, n, n_len);
    d[n_len - 1] -= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_SUCCESS);
    memset(d, 0, n_len);
    d[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_SUCCESS);
    CHECK(memcmp(out, c + 1, n_len) == 0); /* 1 * P = P: the shared secret is P's x-coordinate */
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, d), PQH_SUCCESS);
    CHECK_EQ_INT(out[0], 0x30); /* DER SEQUENCE */

    /* public key of a private scalar: that of a generated key pair; 1 gives the generator, whose
     * x-coordinate is the shared secret with scalar 1; 0 and n are rejected */
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, b), PQH_SUCCESS);
    CHECK(memcmp(d, a, m->pk_len) == 0);
    memset(d, 0, m->pk_len);
    CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(sig, d, b), PQH_SUCCESS); /* the same key pair */
    CHECK(memcmp(d, a, m->pk_len) == 0);
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, b), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(sig, msg, 1, out, sig_len, NULL, 0, a), PQH_SUCCESS);
    memset(c, 0, n_len);
    c[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, c), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, c), PQH_SUCCESS);
    CHECK(memcmp(out, d + 1, n_len) == 0);
    memset(c, 0, n_len);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, c), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, n), PQH_ERROR);

    /* derandomised encapsulation: coins 1 give the generator as ct and pk's x-coordinate as ss;
     * coins 0 and n are rejected, with ss cleansed; an off-curve pk is rejected */
    c[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, c), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, e, c), PQH_SUCCESS);
    CHECK(memcmp(d, e, m->ct_len) == 0);
    CHECK(memcmp(out, a + 1, n_len) == 0);
    c[n_len - 1] = 0;
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, c), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, n), PQH_ERROR);
    c[n_len - 1] = 1;
    memcpy(e, a, m->pk_len);
    e[m->pk_len - 1] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, e, c), PQH_ERROR);
}

int main(void) {
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_xdh();
    test_ed25519();
    ec_rules(PQH_COMP_ECDH_P256, PQH_COMP_ECDSA_P256_SHA256, order_p256);
    ec_rules(PQH_COMP_ECDH_P384, PQH_COMP_ECDSA_P384_SHA384, order_p384);
    PQH_destroy();
    return TEST_RESULT();
}
